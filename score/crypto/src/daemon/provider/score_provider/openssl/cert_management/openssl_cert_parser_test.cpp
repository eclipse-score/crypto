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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/openssl_cert_parser.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/openssl_distinguished_name.hpp"
#include "score/crypto/types/distinguished_name.hpp"

#include <gtest/gtest.h>

#include <openssl/asn1.h>
#include <openssl/bio.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <ctime>
#include <fstream>
#include <iterator>
#include <limits>
#include <map>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace
{
using score::crypto::FormatType;
using score::crypto::daemon::cert_management::CrlData;
using score::crypto::daemon::common::DaemonErrorCode;
using score::crypto::daemon::common::ProviderId;
using score::crypto::daemon::provider::score_provider::openssl::OpenSslCertParser;

// ---------------------------------------------------------------------------
// ParseCertificate / ParseCertificates tests
// ---------------------------------------------------------------------------

std::string ReadCertificateVector()
{
    std::ifstream input{"score/tests/test_vectors/certificate/basic/certificate.pem"};
    return {std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
}

TEST(OpenSslCertParserTest, ParsesPemCertificateAndExtractsMetadata)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    OpenSslCertParser parser{ProviderId{1U}};
    const auto result =
        parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size(), FormatType::kPem);

    ASSERT_TRUE(result.has_value());
    ASSERT_NE(*result, nullptr);
    EXPECT_EQ((*result)->GetFormat(), FormatType::kPem);
    EXPECT_EQ((*result)->GetSubject(), "CN=cert-management-test,O=Eclipse");
    EXPECT_EQ((*result)->GetIssuer(), "CN=cert-management-test,O=Eclipse");
    EXPECT_TRUE((*result)->IsCA());
    EXPECT_EQ((*result)->GetSkid().size(), 20U);
    EXPECT_EQ((*result)->GetFingerprint().size(), score::crypto::kSha256FingerprintSize);
    EXPECT_EQ((*result)->GetRawBytes().size(), pem.size());
}

std::string ReadVector(const std::string& relative_path)
{
    std::ifstream input{"score/tests/test_vectors/certificate/" + relative_path};
    return {std::istreambuf_iterator<char>{input}, std::istreambuf_iterator<char>{}};
}

TEST(OpenSslCertParserTest, PublicKeyAlgorithmNameComesFromTheCatalog)
{
    // Names are the catalog spellings. Ed448 has no key row in the catalog, so its name is empty.
    const std::map<std::string, std::string> expected{
        {"basic/certificate.pem", "RSA-2048"},
        {"algorithm_variety/rsa_3072.pem", "RSA-3072"},
        {"algorithm_variety/rsa_4096.pem", "RSA-4096"},
        {"algorithm_variety/ec_p256.pem", "ECDSA-P256"},
        {"algorithm_variety/ec_p384.pem", "ECDSA-P384"},
        {"algorithm_variety/ec_p521.pem", "ECDSA-P521"},
        {"algorithm_variety/ed25519.pem", "Ed25519"},
        {"algorithm_variety/ed448.pem", ""},
    };
    for (const auto& [path, name] : expected)
    {
        const auto pem = ReadVector(path);
        ASSERT_FALSE(pem.empty()) << path;
        OpenSslCertParser parser{ProviderId{1U}};
        const auto result =
            parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size(), FormatType::kPem);
        ASSERT_TRUE(result.has_value()) << path;
        EXPECT_EQ((*result)->GetChainMetadata().public_key_algorithm, name) << path;
        EXPECT_FALSE((*result)->GetChainMetadata().public_key_der.empty()) << path;
    }
}

TEST(OpenSslCertParserTest, ParsesPemBundleIntoSeparateCertificateObjects)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    const auto bundle = pem + pem;
    OpenSslCertParser parser{ProviderId{1U}};
    const auto result =
        parser.ParseCertificates(reinterpret_cast<const std::uint8_t*>(bundle.data()), bundle.size(), FormatType::kPem);

    ASSERT_TRUE(result.has_value());
    ASSERT_EQ(result->size(), 2U);
    EXPECT_EQ((*result)[0]->GetFormat(), FormatType::kDer);
    EXPECT_EQ((*result)[1]->GetFormat(), FormatType::kDer);
    EXPECT_TRUE(std::equal((*result)[0]->GetFingerprint().begin(),
                           (*result)[0]->GetFingerprint().end(),
                           (*result)[1]->GetFingerprint().begin(),
                           (*result)[1]->GetFingerprint().end()));
}

TEST(OpenSslCertParserTest, RejectsMalformedCertificate)
{
    constexpr std::string_view malformed{"not a certificate"};
    OpenSslCertParser parser{ProviderId{1U}};
    const auto result = parser.ParseCertificate(
        reinterpret_cast<const std::uint8_t*>(malformed.data()), malformed.size(), FormatType::kPem);

    EXPECT_FALSE(result.has_value());
}

TEST(OpenSslCertParserTest, RejectsCertificateWithTrailingDerBytes)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    OpenSslCertParser parser{ProviderId{1U}};
    const auto parsed =
        parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size(), FormatType::kPem);
    ASSERT_TRUE(parsed.has_value());

    auto der = parser.EncodeCertificate(*(*parsed), FormatType::kDer);
    ASSERT_TRUE(der.has_value());
    der->push_back(0x00U);

    const auto result = parser.ParseCertificate(der->data(), der->size(), FormatType::kDer);
    EXPECT_FALSE(result.has_value());
}

TEST(OpenSslCertParserTest, RejectsPemBundleInSingleCertificateParse)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    const auto bundle = pem + pem;
    OpenSslCertParser parser{ProviderId{1U}};
    const auto result =
        parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(bundle.data()), bundle.size(), FormatType::kPem);
    EXPECT_FALSE(result.has_value());
}

// A format other than DER or PEM is refused, even for input that would parse as PEM.
TEST(OpenSslCertParserTest, ParseCertificate_FormatNeitherDerNorPem_IsInvalidArgument)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    OpenSslCertParser parser{ProviderId{1U}};
    for (const auto format : {FormatType::kRaw, static_cast<FormatType>(0xFFU)})
    {
        const auto result =
            parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size(), format);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    }
}

// A format other than DER or PEM is refused, even for input that would parse as a PEM sequence.
TEST(OpenSslCertParserTest, ParseCertificates_FormatNeitherDerNorPem_IsInvalidArgument)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    const auto bundle = pem + pem;
    OpenSslCertParser parser{ProviderId{1U}};
    for (const auto format : {FormatType::kRaw, static_cast<FormatType>(0xFFU)})
    {
        const auto result =
            parser.ParseCertificates(reinterpret_cast<const std::uint8_t*>(bundle.data()), bundle.size(), format);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
    }
}

TEST(OpenSslCertParserTest, EncodesCertificateInRequestedFormat)
{
    const auto pem = ReadCertificateVector();
    ASSERT_FALSE(pem.empty());
    OpenSslCertParser parser{ProviderId{1U}};
    const auto parsed =
        parser.ParseCertificate(reinterpret_cast<const std::uint8_t*>(pem.data()), pem.size(), FormatType::kPem);
    ASSERT_TRUE(parsed.has_value());

    const auto der = parser.EncodeCertificate(*(*parsed), FormatType::kDer);
    ASSERT_TRUE(der.has_value());
    ASSERT_FALSE(der->empty());
    EXPECT_EQ(der->front(), 0x30U);

    const auto pem_again = parser.EncodeCertificate(*(*parsed), FormatType::kPem);
    ASSERT_TRUE(pem_again.has_value());
    const std::string encoded_pem{pem_again->begin(), pem_again->end()};
    EXPECT_NE(encoded_pem.find("-----BEGIN CERTIFICATE-----"), std::string::npos);

    const auto reparsed = parser.ParseCertificate(der->data(), der->size(), FormatType::kDer);
    ASSERT_TRUE(reparsed.has_value());
    EXPECT_TRUE(std::equal((*parsed)->GetFingerprint().begin(),
                           (*parsed)->GetFingerprint().end(),
                           (*reparsed)->GetFingerprint().begin(),
                           (*reparsed)->GetFingerprint().end()));
}

// ---------------------------------------------------------------------------
// ValidateCrl tests
//
// The fixture generates two independent self-signed CA + CRL bundles in-memory
// using the OpenSSL C API so that tests are fully hermetic — no committed
// private keys are required.
//
// CaA  — positive tests: valid CRL signed by CaA, CaA cert as issuer.
// CaB  — issuer-mismatch tests: CaA CRL presented with CaB cert as issuer.
//
// Test coverage:
//   - DER CRL + DER issuer cert                  → success, epoch > 0
//   - PEM CRL + PEM issuer cert                  → success, epoch > 0
//   - DER CRL + PEM issuer cert (cross-format)   → success
//   - PEM CRL + DER issuer cert (cross-format)   → success
//   - nextUpdate epoch is strictly in the future  → epoch > now
//   - DER and PEM paths return identical epoch    → consistency
//   - Issuer DN mismatch (CaA CRL + CaB cert)    → kInvalidArgument
//   - Tampered CRL signature (byte flip in sig)  → kOperationFailed
//   - Malformed CRL bytes                         → kCertificateParsingFailed
//   - Malformed issuer cert bytes                 → kInvalidArgument
//   - Empty CRL bytes                             → kInvalidArgument
//   - Null issuer cert data pointer               → kInvalidArgument
//   - Zero issuer cert size                       → kInvalidArgument
// ---------------------------------------------------------------------------

// RAII wrappers for OpenSSL objects used exclusively in this test file.
struct EvpPkeyDeleter
{
    void operator()(EVP_PKEY* p) const noexcept
    {
        EVP_PKEY_free(p);
    }
};
struct X509Deleter
{
    void operator()(X509* p) const noexcept
    {
        X509_free(p);
    }
};
struct CrlDeleter
{
    void operator()(X509_CRL* p) const noexcept
    {
        X509_CRL_free(p);
    }
};
struct BioDeleter
{
    void operator()(BIO* p) const noexcept
    {
        BIO_free(p);
    }
};
struct Asn1TimeDeleter
{
    void operator()(ASN1_TIME* p) const noexcept
    {
        ASN1_TIME_free(p);
    }
};

using EvpPkeyPtr = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;
using X509Ptr = std::unique_ptr<X509, X509Deleter>;
using CrlPtr = std::unique_ptr<X509_CRL, CrlDeleter>;
using BioPtr = std::unique_ptr<BIO, BioDeleter>;
using Asn1TimePtr = std::unique_ptr<ASN1_TIME, Asn1TimeDeleter>;

// Generate a 2048-bit RSA key pair.
EvpPkeyPtr GenerateRsaKey()
{
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
    if (!ctx)
        return {};
    EVP_PKEY_keygen_init(ctx);
    EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, 2048);
    EVP_PKEY* raw = nullptr;
    EVP_PKEY_keygen(ctx, &raw);
    EVP_PKEY_CTX_free(ctx);
    return EvpPkeyPtr{raw};
}

// Build a minimal self-signed CA certificate. Subject/issuer = CN=<cn>,O=Eclipse.
X509Ptr MakeSelfSignedCert(EVP_PKEY* pkey, const char* cn)
{
    X509Ptr cert{X509_new()};
    if (!cert)
        return {};
    X509_set_version(cert.get(), 2);  // version 3
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    X509_gmtime_adj(X509_getm_notBefore(cert.get()), 0);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365L * 24L * 3600L);
    X509_set_pubkey(cert.get(), pkey);
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>(cn), -1, -1, 0);
    X509_NAME_add_entry_by_txt(name, "O", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Eclipse"), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name);
    X509_sign(cert.get(), pkey, EVP_sha256());
    return cert;
}

// Build and sign an empty CRL (no revoked entries, nextUpdate = now + 365 days unless omitted).
CrlPtr MakeSignedCrl(X509* issuer, EVP_PKEY* issuer_key, bool include_next_update = true)
{
    CrlPtr crl{X509_CRL_new()};
    if (!crl)
        return {};
    X509_CRL_set_version(crl.get(), 1);  // 1 = CRL v2 in OpenSSL's enum
    X509_CRL_set_issuer_name(crl.get(), X509_get_subject_name(issuer));
    {
        Asn1TimePtr last{ASN1_TIME_new()};
        X509_gmtime_adj(last.get(), 0);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509_CRL_set1_lastUpdate(crl.get(), last.get());
#else
        X509_CRL_set_lastUpdate(crl.get(), last.get());
#endif
    }
    if (include_next_update)
    {
        Asn1TimePtr next{ASN1_TIME_new()};
        X509_gmtime_adj(next.get(), 365L * 24L * 3600L);
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        X509_CRL_set1_nextUpdate(crl.get(), next.get());
#else
        X509_CRL_set_nextUpdate(crl.get(), next.get());
#endif
    }
    X509_CRL_sign(crl.get(), issuer_key, EVP_sha256());
    return crl;
}

// Serialise an X509 certificate to raw DER bytes.
std::vector<uint8_t> X509ToDer(X509* cert)
{
    uint8_t* buf = nullptr;
    const int len = i2d_X509(cert, &buf);
    if (len <= 0)
        return {};
    std::vector<uint8_t> out(buf, buf + len);
    OPENSSL_free(buf);
    return out;
}

// Serialise an X509 certificate to PEM bytes.
std::vector<uint8_t> X509ToPem(X509* cert)
{
    BioPtr bio{BIO_new(BIO_s_mem())};
    PEM_write_bio_X509(bio.get(), cert);
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    return {reinterpret_cast<const uint8_t*>(data), reinterpret_cast<const uint8_t*>(data) + len};
}

// ---------------------------------------------------------------------------
// Structured distinguished names — hermetic certificates with explicit ASN.1 value tags.
// ---------------------------------------------------------------------------

namespace dn_oids = score::crypto::distinguished_name_oids;
using score::crypto::DistinguishedName;
using score::crypto::daemon::provider::openssl::detail::ExtractDistinguishedName;
using X509NamePtr = std::unique_ptr<X509_NAME, decltype(&X509_NAME_free)>;

bool AddNameAttribute(X509_NAME* name,
                      std::string_view oid,
                      std::string_view value,
                      int tag = V_ASN1_UTF8STRING,
                      int set = 0)
{
    if (name == nullptr || value.size() > static_cast<std::size_t>(std::numeric_limits<int>::max()))
    {
        return false;
    }
    const std::string numeric_oid{oid};
    return X509_NAME_add_entry_by_txt(name,
                                      numeric_oid.c_str(),
                                      tag,
                                      reinterpret_cast<const unsigned char*>(value.data()),
                                      static_cast<int>(value.size()),
                                      -1,
                                      set) == 1;
}

// Independent expected TLV bytes: no AttributeTypeAndValue sequence or OID is included.
std::vector<std::uint8_t> ExpectedStringDer(std::uint8_t tag, std::string_view value)
{
    std::vector<std::uint8_t> der{tag};
    if (value.size() < 128U)
    {
        der.push_back(static_cast<std::uint8_t>(value.size()));
    }
    else
    {
        std::vector<std::uint8_t> length_bytes;
        for (auto length = value.size(); length != 0U; length >>= 8U)
        {
            length_bytes.push_back(static_cast<std::uint8_t>(length & 0xFFU));
        }
        der.push_back(static_cast<std::uint8_t>(0x80U | length_bytes.size()));
        der.insert(der.end(), length_bytes.rbegin(), length_bytes.rend());
    }
    der.insert(der.end(), value.begin(), value.end());
    return der;
}

// Compare against decoded X509_NAME entries, not insertion order: DER sorts each RDN's SET.
void ExpectMatchesDecodedName(const DistinguishedName& actual, const X509_NAME* decoded_name)
{
    ASSERT_NE(decoded_name, nullptr);
    const int count = X509_NAME_entry_count(decoded_name);
    ASSERT_GE(count, 0);
    std::size_t rdn_index = 0U;
    std::size_t attribute_index = 0U;
    int previous_set = -1;
    for (int index = 0; index < count; ++index)
    {
        X509_NAME_ENTRY* entry = X509_NAME_get_entry(decoded_name, index);
        ASSERT_NE(entry, nullptr);
        const int set = X509_NAME_ENTRY_set(entry);
        ASSERT_GE(set, 0);
        if (index != 0 && set != previous_set)
        {
            ASSERT_LT(rdn_index, actual.rdns.size());
            EXPECT_EQ(actual.rdns[rdn_index].size(), attribute_index);
            ++rdn_index;
            attribute_index = 0U;
        }
        ASSERT_LT(rdn_index, actual.rdns.size());
        ASSERT_LT(attribute_index, actual.rdns[rdn_index].size());
        const auto& attribute = actual.rdns[rdn_index][attribute_index];
        const ASN1_OBJECT* object = X509_NAME_ENTRY_get_object(entry);
        ASSERT_NE(object, nullptr);
        const std::unique_ptr<ASN1_OBJECT, decltype(&ASN1_OBJECT_free)> expected_oid{
            OBJ_txt2obj(attribute.oid.c_str(), 1), &ASN1_OBJECT_free};
        ASSERT_TRUE(expected_oid);
        EXPECT_EQ(OBJ_cmp(object, expected_oid.get()), 0);

        const ASN1_STRING* value = X509_NAME_ENTRY_get_data(entry);
        ASSERT_NE(value, nullptr);
        const int length = ASN1_STRING_length(value);
        ASSERT_GE(length, 0);
        const unsigned char* data = ASN1_STRING_get0_data(value);
        ASSERT_TRUE(length == 0 || data != nullptr);
        const std::string_view bytes =
            length == 0 ? std::string_view{}
                        : std::string_view{reinterpret_cast<const char*>(data), static_cast<std::size_t>(length)};
        EXPECT_EQ(attribute.der_value, ExpectedStringDer(static_cast<std::uint8_t>(ASN1_STRING_type(value)), bytes));
        ++attribute_index;
        previous_set = set;
    }
    if (count == 0)
    {
        EXPECT_TRUE(actual.rdns.empty());
    }
    else
    {
        ASSERT_LT(rdn_index, actual.rdns.size());
        EXPECT_EQ(actual.rdns[rdn_index].size(), attribute_index);
        EXPECT_EQ(actual.rdns.size(), rdn_index + 1U);
    }
}

class DistinguishedNameParserTest : public ::testing::TestWithParam<FormatType>
{
  protected:
    static void SetUpTestSuite()
    {
        s_key = GenerateRsaKey();
        ASSERT_TRUE(s_key);
    }

    static void TearDownTestSuite()
    {
        s_key.reset();
    }

    void SetUp() override
    {
        ASSERT_TRUE(s_key);
        cert_ = MakeSelfSignedCert(s_key.get(), "Structured-name-test");
        ASSERT_TRUE(cert_);
        subject_.reset(X509_NAME_new());
        issuer_.reset(X509_NAME_new());
        ASSERT_TRUE(subject_);
        ASSERT_TRUE(issuer_);
        ASSERT_TRUE(AddNameAttribute(issuer_.get(), dn_oids::kCommonName, "Certificate issuer"));
        ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notBefore(cert_.get()), "20200101000000Z"), 1);
        ASSERT_EQ(ASN1_TIME_set_string(X509_getm_notAfter(cert_.get()), "20400101000000Z"), 1);
    }

    void Encode()
    {
        ASSERT_EQ(X509_set_subject_name(cert_.get(), subject_.get()), 1);
        ASSERT_EQ(X509_set_issuer_name(cert_.get(), issuer_.get()), 1);
        ASSERT_GT(X509_sign(cert_.get(), s_key.get(), EVP_sha256()), 0);
        encoded_ = GetParam() == FormatType::kDer ? X509ToDer(cert_.get()) : X509ToPem(cert_.get());
        ASSERT_FALSE(encoded_.empty());
    }

    score::crypto::Expected<score::crypto::daemon::cert_management::CertObject::Sptr, DaemonErrorCode> Parse()
    {
        return parser_.ParseCertificate(encoded_.data(), encoded_.size(), GetParam());
    }

    X509Ptr Decode() const
    {
        if (GetParam() == FormatType::kDer)
        {
            const unsigned char* cursor = encoded_.data();
            return X509Ptr{d2i_X509(nullptr, &cursor, static_cast<long>(encoded_.size()))};
        }
        const BioPtr bio{BIO_new_mem_buf(encoded_.data(), static_cast<int>(encoded_.size()))};
        if (!bio)
        {
            return {};
        }
        return X509Ptr{PEM_read_bio_X509(bio.get(), nullptr, nullptr, nullptr)};
    }

    static EvpPkeyPtr s_key;
    X509Ptr cert_;
    X509NamePtr subject_{nullptr, &X509_NAME_free};
    X509NamePtr issuer_{nullptr, &X509_NAME_free};
    std::vector<std::uint8_t> encoded_;
    OpenSslCertParser parser_{ProviderId{1U}};
};

EvpPkeyPtr DistinguishedNameParserTest::s_key;

TEST_P(DistinguishedNameParserTest, ExtractsAllTenWellKnownAttributes)
{
    const std::array<std::pair<std::string_view, std::string_view>, 10U> attributes{{
        {dn_oids::kCommonName, "Certificate subject"},
        {dn_oids::kOrganization, "Test organization"},
        {dn_oids::kOrganizationalUnit, "Test unit"},
        {dn_oids::kCountry, "DE"},
        {dn_oids::kStateOrProvince, "Test state"},
        {dn_oids::kLocality, "Test locality"},
        {dn_oids::kSerialNumber, "DN-serial-42"},
        {dn_oids::kInitials, "AB"},
        {dn_oids::kGivenName, "Test given name"},
        {dn_oids::kTitle, "Test title"},
    }};
    for (const auto& [oid, value] : attributes)
    {
        ASSERT_TRUE(AddNameAttribute(subject_.get(), oid, value));
    }
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    ASSERT_NE(*result, nullptr);
    const auto& name = (*result)->GetChainMetadata().subject_dn;
    ASSERT_EQ(name.rdns.size(), attributes.size());
    for (std::size_t index = 0U; index < attributes.size(); ++index)
    {
        const auto& [oid, value] = attributes[index];
        ASSERT_EQ(name.rdns[index].size(), 1U);
        const auto* attribute = name.GetFirstValue(oid);
        ASSERT_NE(attribute, nullptr);
        EXPECT_EQ(attribute, &name.rdns[index][0]);
        EXPECT_EQ(attribute->oid, oid);
        ASSERT_TRUE(attribute->utf8_value.has_value());
        EXPECT_EQ(*attribute->utf8_value, value);
        EXPECT_EQ(attribute->der_value, ExpectedStringDer(V_ASN1_UTF8STRING, value));
    }
}

TEST_P(DistinguishedNameParserTest, MissingAttributesAreNotSynthesized)
{
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Only common name"));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto& name = (*result)->GetChainMetadata().subject_dn;
    ASSERT_EQ(name.rdns.size(), 1U);
    ASSERT_EQ(name.rdns[0].size(), 1U);
    EXPECT_EQ(name.GetFirstValue(dn_oids::kOrganization), nullptr);
    EXPECT_TRUE(name.GetValues(dn_oids::kOrganization).empty());
    EXPECT_EQ(name.GetFirstValue("1.2.3.4.999"), nullptr);
}

TEST_P(DistinguishedNameParserTest, RepeatedAttributesRetainSeparateRdnsAndLookupOrder)
{
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kOrganizationalUnit, "First unit"));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Between units"));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kOrganizationalUnit, "Second unit"));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kOrganizationalUnit, "First unit"));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto& name = (*result)->GetChainMetadata().subject_dn;
    ASSERT_EQ(name.rdns.size(), 4U);
    const auto units = name.GetValues(dn_oids::kOrganizationalUnit);
    ASSERT_EQ(units.size(), 3U);
    EXPECT_EQ(&units[0].get(), &name.rdns[0][0]);
    EXPECT_EQ(&units[1].get(), &name.rdns[2][0]);
    EXPECT_EQ(&units[2].get(), &name.rdns[3][0]);
    EXPECT_EQ(units[0].get().utf8_value, "First unit");
    EXPECT_EQ(units[1].get().utf8_value, "Second unit");
    EXPECT_EQ(units[2].get().utf8_value, "First unit");
    EXPECT_EQ(name.GetFirstValue(dn_oids::kOrganizationalUnit), &units[0].get());
}

TEST_P(DistinguishedNameParserTest, MultiValuedRdnRetainsDecodedSetOrderAndBoundaries)
{
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Before set"));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kOrganizationalUnit, "Unit value deliberately longer"));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "CN", V_ASN1_UTF8STRING, -1));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kOrganization, "After set"));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto decoded = Decode();
    ASSERT_TRUE(decoded);
    const auto& name = (*result)->GetChainMetadata().subject_dn;
    ASSERT_EQ(name.rdns.size(), 3U);
    EXPECT_EQ(name.rdns[0].size(), 1U);
    EXPECT_EQ(name.rdns[1].size(), 2U);
    EXPECT_EQ(name.rdns[2].size(), 1U);
    ASSERT_NO_FATAL_FAILURE(ExpectMatchesDecodedName(name, X509_get_subject_name(decoded.get())));
    const auto common_names = name.GetValues(dn_oids::kCommonName);
    ASSERT_EQ(common_names.size(), 2U);
    EXPECT_EQ(common_names[0].get().utf8_value, "Before set");
    EXPECT_EQ(common_names[1].get().utf8_value, "CN");
}

TEST_P(DistinguishedNameParserTest, ArbitraryLongNumericOidIsNotTruncated)
{
    std::string oid{"1.2.840.113549"};
    for (int index = 0; index < 120; ++index)
    {
        oid += ".123456789";
    }
    ASSERT_GT(oid.size(), 1024U);
    ASSERT_TRUE(AddNameAttribute(subject_.get(), oid, "Unknown attribute"));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto& name = (*result)->GetChainMetadata().subject_dn;
    ASSERT_EQ(name.rdns.size(), 1U);
    const auto* attribute = name.GetFirstValue(oid);
    ASSERT_NE(attribute, nullptr);
    EXPECT_EQ(attribute->oid, oid);
    EXPECT_EQ(attribute->utf8_value, "Unknown attribute");
    EXPECT_EQ(attribute->der_value, ExpectedStringDer(V_ASN1_UTF8STRING, "Unknown attribute"));
}

TEST_P(DistinguishedNameParserTest, Utf8NonAsciiAndEmbeddedNullRetainExactLengths)
{
    const std::string utf8{
        "Gr\xC3\xBC\xC3\x9F"
        "e \xE6\x9D\xB1\xE4\xBA\xAC"};
    const std::string with_null{"left\0right", 10U};
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, utf8));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kOrganizationalUnit, with_null));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto& name = (*result)->GetChainMetadata().subject_dn;
    const auto* common_name = name.GetFirstValue(dn_oids::kCommonName);
    const auto* unit = name.GetFirstValue(dn_oids::kOrganizationalUnit);
    ASSERT_NE(common_name, nullptr);
    ASSERT_NE(unit, nullptr);
    EXPECT_EQ(common_name->utf8_value, utf8);
    EXPECT_EQ(common_name->der_value, ExpectedStringDer(V_ASN1_UTF8STRING, utf8));
    EXPECT_EQ(unit->utf8_value, with_null);
    EXPECT_EQ(unit->der_value, ExpectedStringDer(V_ASN1_UTF8STRING, with_null));
}

TEST_P(DistinguishedNameParserTest, PrintableAndUtf8SameTextHaveDifferentValueDer)
{
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Same text", V_ASN1_PRINTABLESTRING));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Same text", V_ASN1_UTF8STRING));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto values = (*result)->GetChainMetadata().subject_dn.GetValues(dn_oids::kCommonName);
    ASSERT_EQ(values.size(), 2U);
    EXPECT_EQ(values[0].get().utf8_value, "Same text");
    EXPECT_EQ(values[0].get().utf8_value, values[1].get().utf8_value);
    EXPECT_EQ(values[0].get().der_value, ExpectedStringDer(V_ASN1_PRINTABLESTRING, "Same text"));
    EXPECT_EQ(values[1].get().der_value, ExpectedStringDer(V_ASN1_UTF8STRING, "Same text"));
    EXPECT_NE(values[0].get().der_value, values[1].get().der_value);
}

TEST_P(DistinguishedNameParserTest, ConvertsAdditionalSupportedStringTypesAndRetainsTags)
{
    struct StringValue
    {
        int tag;
        std::string encoded;
        std::string utf8;
    };
    const std::array<StringValue, 5U> values{{
        {V_ASN1_IA5STRING, "mail@example.test", "mail@example.test"},
        {V_ASN1_T61STRING, std::string{"caf\xE9", 4U}, "caf\xC3\xA9"},
        {V_ASN1_NUMERICSTRING, "123 456", "123 456"},
        {V_ASN1_BMPSTRING, std::string{"\x00\x41\x00\xE9", 4U}, "A\xC3\xA9"},
        {V_ASN1_UNIVERSALSTRING, std::string{"\x00\x00\x00\x41\x00\x00\x03\xA9", 8U}, "A\xCE\xA9"},
    }};
    constexpr std::string_view oid{"1.2.3.4.5"};
    for (const auto& value : values)
    {
        ASSERT_TRUE(AddNameAttribute(subject_.get(), oid, value.encoded, value.tag));
    }
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto attributes = (*result)->GetChainMetadata().subject_dn.GetValues(oid);
    ASSERT_EQ(attributes.size(), values.size());
    for (std::size_t index = 0U; index < values.size(); ++index)
    {
        EXPECT_EQ(attributes[index].get().utf8_value, values[index].utf8);
        EXPECT_EQ(attributes[index].get().der_value,
                  ExpectedStringDer(static_cast<std::uint8_t>(values[index].tag), values[index].encoded));
    }
}

TEST_P(DistinguishedNameParserTest, LongValueRetainsDerLongFormLength)
{
    const std::string text(180U, 'x');
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, text));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto* attribute = (*result)->GetChainMetadata().subject_dn.GetFirstValue(dn_oids::kCommonName);
    ASSERT_NE(attribute, nullptr);
    EXPECT_EQ(attribute->utf8_value, text);
    EXPECT_EQ(attribute->der_value, ExpectedStringDer(V_ASN1_UTF8STRING, text));
    ASSERT_EQ(attribute->der_value.size(), 183U);
    EXPECT_EQ(attribute->der_value[1], 0x81U);
    EXPECT_EQ(attribute->der_value[2], 180U);
}

TEST_P(DistinguishedNameParserTest, NonTextBitStringRetainsDerWithoutUtf8WhenAccepted)
{
    constexpr std::string_view oid{"1.2.3.4.6"};
    const std::string bits(1U, static_cast<char>(0xFFU));
    if (!AddNameAttribute(subject_.get(), oid, bits, V_ASN1_BIT_STRING))
    {
        ERR_clear_error();
        GTEST_SKIP() << "This OpenSSL configuration does not accept BIT STRING name entries";
    }
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto decoded = Decode();
    if (!decoded)
    {
        ERR_clear_error();
        GTEST_SKIP() << "This OpenSSL configuration does not decode BIT STRING name entries";
    }
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto* attribute = (*result)->GetChainMetadata().subject_dn.GetFirstValue(oid);
    ASSERT_NE(attribute, nullptr);
    EXPECT_FALSE(attribute->utf8_value.has_value());
    EXPECT_EQ(attribute->der_value, (std::vector<std::uint8_t>{0x03U, 0x02U, 0x00U, 0xFFU}));
    // A failed optional conversion must also leave the PEM bundle EOF check usable.
    const auto bundle = parser_.ParseCertificates(encoded_.data(), encoded_.size(), GetParam());
    ASSERT_TRUE(bundle.has_value());
    ASSERT_EQ(bundle->size(), 1U);
    EXPECT_EQ((*bundle)[0]->GetChainMetadata().subject_dn, (*result)->GetChainMetadata().subject_dn);
}

TEST_P(DistinguishedNameParserTest, SubjectAndIssuerAreIndependentAndDnSerialIsNotCertificateSerial)
{
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Certificate subject"));
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kSerialNumber, "DN-serial-42", V_ASN1_PRINTABLESTRING));
    ASSERT_TRUE(AddNameAttribute(issuer_.get(), dn_oids::kOrganization, "Issuer organization"));
    ASSERT_EQ(ASN1_INTEGER_set(X509_get_serialNumber(cert_.get()), 0x1234L), 1);
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto result = Parse();
    ASSERT_TRUE(result.has_value());
    const auto& metadata = (*result)->GetChainMetadata();
    EXPECT_NE(metadata.subject_dn, metadata.issuer_dn);
    const auto* subject = metadata.subject_dn.GetFirstValue(dn_oids::kCommonName);
    const auto* issuer = metadata.issuer_dn.GetFirstValue(dn_oids::kCommonName);
    const auto* dn_serial = metadata.subject_dn.GetFirstValue(dn_oids::kSerialNumber);
    ASSERT_NE(subject, nullptr);
    ASSERT_NE(issuer, nullptr);
    ASSERT_NE(dn_serial, nullptr);
    EXPECT_EQ(subject->utf8_value, "Certificate subject");
    EXPECT_EQ(issuer->utf8_value, "Certificate issuer");
    EXPECT_EQ(dn_serial->utf8_value, "DN-serial-42");
    EXPECT_EQ(metadata.serial_number_hex, "1234");
    EXPECT_EQ(metadata.issuer_dn.GetFirstValue(dn_oids::kSerialNumber), nullptr);
    EXPECT_EQ(metadata.subject_canonical, "CN=Certificate subject,serialNumber=DN-serial-42");
    EXPECT_EQ(metadata.issuer_canonical, "CN=Certificate issuer,O=Issuer organization");
    const auto decoded = Decode();
    ASSERT_TRUE(decoded);
    ASSERT_NO_FATAL_FAILURE(ExpectMatchesDecodedName(metadata.subject_dn, X509_get_subject_name(decoded.get())));
    ASSERT_NO_FATAL_FAILURE(ExpectMatchesDecodedName(metadata.issuer_dn, X509_get_issuer_name(decoded.get())));
}

TEST_P(DistinguishedNameParserTest, BundleObjectsRetainTheirOwnStructuredNames)
{
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "First subject"));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto first = Parse();
    ASSERT_TRUE(first.has_value());
    const auto first_bytes = encoded_;

    subject_.reset(X509_NAME_new());
    ASSERT_TRUE(subject_);
    ASSERT_TRUE(AddNameAttribute(subject_.get(), dn_oids::kCommonName, "Second subject"));
    ASSERT_NO_FATAL_FAILURE(Encode());
    const auto second = Parse();
    ASSERT_TRUE(second.has_value());
    auto bytes = first_bytes;
    bytes.insert(bytes.end(), encoded_.begin(), encoded_.end());
    const auto bundle = parser_.ParseCertificates(bytes.data(), bytes.size(), GetParam());
    ASSERT_TRUE(bundle.has_value());
    ASSERT_EQ(bundle->size(), 2U);
    EXPECT_EQ((*bundle)[0]->GetChainMetadata().subject_dn, (*first)->GetChainMetadata().subject_dn);
    EXPECT_EQ((*bundle)[1]->GetChainMetadata().subject_dn, (*second)->GetChainMetadata().subject_dn);
    EXPECT_NE((*bundle)[0]->GetChainMetadata().subject_dn, (*bundle)[1]->GetChainMetadata().subject_dn);
    EXPECT_EQ((*bundle)[0]->GetChainMetadata().issuer_dn, (*bundle)[1]->GetChainMetadata().issuer_dn);
}

INSTANTIATE_TEST_SUITE_P(DerAndPem,
                         DistinguishedNameParserTest,
                         ::testing::Values(FormatType::kDer, FormatType::kPem),
                         [](const ::testing::TestParamInfo<FormatType>& info) {
                             return info.param == FormatType::kDer ? "Der" : "Pem";
                         });

TEST(OpenSslDistinguishedNameTest, RejectsNullBorrowedName)
{
    const auto result = ExtractDistinguishedName(nullptr);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kCertificateParsingFailed);
}

TEST(OpenSslDistinguishedNameTest, EmptyNameHasNoRdns)
{
    const X509NamePtr name{X509_NAME_new(), &X509_NAME_free};
    ASSERT_TRUE(name);
    const auto result = ExtractDistinguishedName(name.get());
    ASSERT_TRUE(result.has_value());
    EXPECT_TRUE(result->rdns.empty());
}

TEST(OpenSslDistinguishedNameTest, InvalidUtf8ConversionKeepsValueDer)
{
    const X509NamePtr name{X509_NAME_new(), &X509_NAME_free};
    ASSERT_TRUE(name);
    const std::string invalid_utf8{"\xC3\x28", 2U};
    ASSERT_TRUE(AddNameAttribute(name.get(), dn_oids::kCommonName, invalid_utf8));
    // Test the borrowed-name helper directly; certificate canonicalization may reject invalid text before parsing.
    const auto result = ExtractDistinguishedName(name.get());
    ASSERT_TRUE(result.has_value());
    const auto* attribute = result->GetFirstValue(dn_oids::kCommonName);
    ASSERT_NE(attribute, nullptr);
    EXPECT_FALSE(attribute->utf8_value.has_value());
    EXPECT_EQ(attribute->der_value, ExpectedStringDer(V_ASN1_UTF8STRING, invalid_utf8));
    EXPECT_EQ(ERR_peek_last_error(), 0UL);
}

// Serialise an X509_CRL to raw DER bytes.
std::vector<uint8_t> CrlToDer(X509_CRL* crl)
{
    uint8_t* buf = nullptr;
    const int len = i2d_X509_CRL(crl, &buf);
    if (len <= 0)
        return {};
    std::vector<uint8_t> out(buf, buf + len);
    OPENSSL_free(buf);
    return out;
}

// Serialise an X509_CRL to PEM bytes.
std::vector<uint8_t> CrlToPem(X509_CRL* crl)
{
    BioPtr bio{BIO_new(BIO_s_mem())};
    PEM_write_bio_X509_CRL(bio.get(), crl);
    char* data = nullptr;
    const long len = BIO_get_mem_data(bio.get(), &data);
    return {reinterpret_cast<const uint8_t*>(data), reinterpret_cast<const uint8_t*>(data) + len};
}

// ---------------------------------------------------------------------------
// Fixture — generates two CA + CRL bundles once for the whole test suite.
// ---------------------------------------------------------------------------

struct CaBundle
{
    std::vector<uint8_t> cert_der;
    std::vector<uint8_t> cert_pem;
    std::vector<uint8_t> crl_der;
    std::vector<uint8_t> crl_pem;
};

class ValidateCrlTest : public ::testing::Test
{
  protected:
    static void SetUpTestSuite()
    {
        // CA A — cert + CRL both generated; used for positive tests.
        {
            auto pkey = GenerateRsaKey();
            ASSERT_TRUE(pkey) << "RSA key generation for CA-A failed";
            auto cert = MakeSelfSignedCert(pkey.get(), "Test-CA-A");
            ASSERT_TRUE(cert) << "Self-signed cert for CA-A failed";
            auto crl = MakeSignedCrl(cert.get(), pkey.get());
            ASSERT_TRUE(crl) << "CRL generation for CA-A failed";
            s_ca_a.cert_der = X509ToDer(cert.get());
            s_ca_a.cert_pem = X509ToPem(cert.get());
            s_ca_a.crl_der = CrlToDer(crl.get());
            s_ca_a.crl_pem = CrlToPem(crl.get());
        }
        // CA B — cert only; its cert is used as the wrong-issuer argument.
        {
            auto pkey = GenerateRsaKey();
            ASSERT_TRUE(pkey) << "RSA key generation for CA-B failed";
            auto cert = MakeSelfSignedCert(pkey.get(), "Test-CA-B");
            ASSERT_TRUE(cert) << "Self-signed cert for CA-B failed";
            s_ca_b.cert_der = X509ToDer(cert.get());
            s_ca_b.cert_pem = X509ToPem(cert.get());
        }
    }

    // Convenience wrapper — calls ValidateCrl with vector data.
    static score::crypto::Expected<score::crypto::CrlMetadata, DaemonErrorCode> Validate(
        const std::vector<uint8_t>& crl,
        FormatType crl_fmt,
        const std::vector<uint8_t>& issuer,
        FormatType issuer_fmt)
    {
        OpenSslCertParser parser{ProviderId{1U}};
        const CrlData crl_data{crl, crl_fmt};
        return parser.ValidateCrl(crl_data, issuer.data(), issuer.size(), issuer_fmt);
    }

    static CaBundle s_ca_a;
    static CaBundle s_ca_b;
};

CaBundle ValidateCrlTest::s_ca_a;
CaBundle ValidateCrlTest::s_ca_b;

// ---------------------------------------------------------------------------
// Happy-path tests
// ---------------------------------------------------------------------------

TEST_F(ValidateCrlTest, ValidDerCrl_DerIssuer_ReturnsNextUpdateEpoch)
{
    const auto result = Validate(s_ca_a.crl_der, FormatType::kDer, s_ca_a.cert_der, FormatType::kDer);
    ASSERT_TRUE(result.has_value());
    EXPECT_GT(result->next_update, 0);
}

TEST_F(ValidateCrlTest, ValidPemCrl_PemIssuer_ReturnsNextUpdateEpoch)
{
    const auto result = Validate(s_ca_a.crl_pem, FormatType::kPem, s_ca_a.cert_pem, FormatType::kPem);
    ASSERT_TRUE(result.has_value());
    EXPECT_GT(result->next_update, 0);
}

TEST_F(ValidateCrlTest, ValidDerCrl_PemIssuer_CrossFormat_ReturnsNextUpdateEpoch)
{
    const auto result = Validate(s_ca_a.crl_der, FormatType::kDer, s_ca_a.cert_pem, FormatType::kPem);
    ASSERT_TRUE(result.has_value());
    EXPECT_GT(result->next_update, 0);
}

TEST_F(ValidateCrlTest, ValidPemCrl_DerIssuer_CrossFormat_ReturnsNextUpdateEpoch)
{
    const auto result = Validate(s_ca_a.crl_pem, FormatType::kPem, s_ca_a.cert_der, FormatType::kDer);
    ASSERT_TRUE(result.has_value());
    EXPECT_GT(result->next_update, 0);
}

// nextUpdate was set to now + 365 days, so the epoch must be strictly in the future.
TEST_F(ValidateCrlTest, ValidCrl_NextUpdateIsInFuture)
{
    const auto result = Validate(s_ca_a.crl_der, FormatType::kDer, s_ca_a.cert_der, FormatType::kDer);
    ASSERT_TRUE(result.has_value());
    const std::int64_t now_epoch = static_cast<std::int64_t>(std::time(nullptr));
    EXPECT_GT(result->next_update, now_epoch);
}

// DER and PEM paths must decode identically — same nextUpdate epoch.
TEST_F(ValidateCrlTest, ValidCrl_DerAndPemReturnSameEpoch)
{
    const auto der_result = Validate(s_ca_a.crl_der, FormatType::kDer, s_ca_a.cert_der, FormatType::kDer);
    const auto pem_result = Validate(s_ca_a.crl_pem, FormatType::kPem, s_ca_a.cert_pem, FormatType::kPem);
    ASSERT_TRUE(der_result.has_value());
    ASSERT_TRUE(pem_result.has_value());
    EXPECT_EQ(der_result->next_update, pem_result->next_update);
    EXPECT_EQ(der_result->this_update, pem_result->this_update);
    EXPECT_EQ(der_result->fingerprint, pem_result->fingerprint);
    EXPECT_EQ(der_result->issuer_fingerprint, pem_result->issuer_fingerprint);
}

// ---------------------------------------------------------------------------
// Negative tests — issuer mismatch and signature failure
// ---------------------------------------------------------------------------

// CRL was signed by CA-A; CA-B cert has a different subject DN (Test-CA-B vs
// Test-CA-A).  The issuer DN check fails before signature verification.
TEST_F(ValidateCrlTest, IssuerDnMismatch_ReturnsInvalidArgument)
{
    const auto result = Validate(s_ca_a.crl_der, FormatType::kDer, s_ca_b.cert_der, FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
}

// Flip a byte 16 bytes from the end of the DER — deep inside the 256-byte RSA
// signature — so the issuer DN check passes but X509_CRL_verify() fails.
TEST_F(ValidateCrlTest, TamperedCrlSignature_ReturnsOperationFailed)
{
    ASSERT_GE(s_ca_a.crl_der.size(), 32U);
    auto tampered = s_ca_a.crl_der;
    tampered[tampered.size() - 16U] ^= 0xFFU;
    const auto result = Validate(tampered, FormatType::kDer, s_ca_a.cert_der, FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kOperationFailed);
}

// ---------------------------------------------------------------------------
// Negative tests — parse failures
// ---------------------------------------------------------------------------

TEST_F(ValidateCrlTest, MalformedCrlBytes_ReturnsCertificateParsingFailed)
{
    const std::vector<uint8_t> garbage{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    const auto result = Validate(garbage, FormatType::kDer, s_ca_a.cert_der, FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kCertificateParsingFailed);
}

TEST_F(ValidateCrlTest, MalformedIssuerCertBytes_ReturnsInvalidArgument)
{
    const std::vector<uint8_t> garbage{0xDE, 0xAD, 0xBE, 0xEF, 0x00, 0x01};
    const auto result = Validate(s_ca_a.crl_der, FormatType::kDer, garbage, FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
}

// ---------------------------------------------------------------------------
// Negative tests — null / zero-size inputs
// ---------------------------------------------------------------------------

TEST_F(ValidateCrlTest, EmptyCrlBytes_ReturnsInvalidArgument)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const auto result = parser.ValidateCrl(CrlData{}, s_ca_a.cert_der.data(), s_ca_a.cert_der.size(), FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
}

TEST_F(ValidateCrlTest, NullIssuerCertData_ReturnsInvalidArgument)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const CrlData crl_data{s_ca_a.crl_der, FormatType::kDer};
    const auto result = parser.ValidateCrl(crl_data, nullptr, s_ca_a.cert_der.size(), FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
}

TEST_F(ValidateCrlTest, ZeroIssuerCertSize_ReturnsInvalidArgument)
{
    OpenSslCertParser parser{ProviderId{1U}};
    const CrlData crl_data{s_ca_a.crl_der, FormatType::kDer};
    const auto result = parser.ValidateCrl(crl_data, s_ca_a.cert_der.data(), 0U, FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kInvalidArgument);
}

// ---------------------------------------------------------------------------
// Profile tests — a CRL without nextUpdate is not stored, since its metadata
// would report the missing field as the epoch value 0.
// ---------------------------------------------------------------------------

TEST_F(ValidateCrlTest, CrlWithoutNextUpdate_ReturnsCertificateParsingFailed)
{
    auto pkey = GenerateRsaKey();
    ASSERT_TRUE(pkey) << "RSA key generation failed";
    auto cert = MakeSelfSignedCert(pkey.get(), "Test-CA-NoNextUpdate");
    ASSERT_TRUE(cert) << "Self-signed cert generation failed";
    auto crl = MakeSignedCrl(cert.get(), pkey.get(), /*include_next_update=*/false);
    ASSERT_TRUE(crl) << "CRL generation failed";

    const auto result = Validate(CrlToDer(crl.get()), FormatType::kDer, X509ToDer(cert.get()), FormatType::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), DaemonErrorCode::kCertificateParsingFailed);
}

// ---------------------------------------------------------------------------
// Epoch boundary — a time one second before the Unix epoch is a valid negative value.
// ---------------------------------------------------------------------------

TEST(OpenSslCertParserTest, ParsesNotBeforeOneSecondBeforeUnixEpoch)
{
    auto pkey = GenerateRsaKey();
    ASSERT_TRUE(pkey) << "RSA key generation failed";
    X509Ptr cert{X509_new()};
    ASSERT_TRUE(cert);
    X509_set_version(cert.get(), 2);
    ASN1_INTEGER_set(X509_get_serialNumber(cert.get()), 1);
    Asn1TimePtr not_before{ASN1_TIME_set(nullptr, -1)};
    ASSERT_TRUE(not_before);
    ASSERT_EQ(X509_set1_notBefore(cert.get(), not_before.get()), 1);
    X509_gmtime_adj(X509_getm_notAfter(cert.get()), 365L * 24L * 3600L);
    X509_set_pubkey(cert.get(), pkey.get());
    X509_NAME* name = X509_get_subject_name(cert.get());
    X509_NAME_add_entry_by_txt(
        name, "CN", MBSTRING_ASC, reinterpret_cast<const unsigned char*>("Pre-Epoch-CA"), -1, -1, 0);
    X509_set_issuer_name(cert.get(), name);
    X509_sign(cert.get(), pkey.get(), EVP_sha256());
    const auto der = X509ToDer(cert.get());

    OpenSslCertParser parser{ProviderId{1U}};
    const auto result = parser.ParseCertificate(der.data(), der.size(), FormatType::kDer);
    ASSERT_TRUE(result.has_value());
    ASSERT_NE(*result, nullptr);
    EXPECT_EQ((*result)->GetNotBefore(), -1);
}

}  // namespace
