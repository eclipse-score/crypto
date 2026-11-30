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

#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_agreement.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_ec_key_pair.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_factory.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_handler.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/key.hpp"
#include "score/tests/utility/test_utility.hpp"

#include <gtest/gtest.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/x509.h>

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include <limits>
#include <memory>
#include <string>
#include <string_view>
#include <vector>

namespace km = score::crypto::daemon::key_management;
namespace common = score::crypto::daemon::common;
namespace openssl = score::crypto::daemon::provider::openssl;

namespace
{
using Error = common::DaemonErrorCode;
using Format = score::crypto::FormatType;
using Permission = score::crypto::KeyOperationPermission;
using Bytes = std::vector<std::uint8_t>;

/// Distinct from kInvalidProviderId and from 0, so a dropped or swapped id fails the comparison.
constexpr common::ProviderId kProviderId{7};

/// Root of the packaged ECDSA test vectors, resolved relative to the runfiles root.
constexpr std::string_view kVectorRoot = "score/tests/test_vectors/ecdsa";

score::crypto::AlgorithmDescriptor Row(std::string_view name)
{
    const auto row = score::crypto::GetAlgorithmDescriptor(name);
    EXPECT_TRUE(row.has_value()) << "not in the catalog: " << name;
    return row.value_or(score::crypto::AlgorithmDescriptor{});
}

Bytes ReadVector(std::string_view relative_path)
{
    return tests::utility::read_bin(std::string{kVectorRoot} + std::string{relative_path});
}

Bytes ReadP256SpkiDer()
{
    return ReadVector("/P256-SHA256/siggen_public_key.der");
}

Bytes ReadP256Pkcs8Der()
{
    return ReadVector("/P256-SHA256/siggen_private_key.der");
}

Bytes ReadEd25519SpkiDer()
{
    return tests::utility::read_bin("score/tests/test_vectors/ed25519/RFC8032/public_key.der");
}

Bytes ReadRsa2048SpkiDer()
{
    return tests::utility::read_bin("score/tests/test_vectors/rsa/RSA2048-SHA256-Positive/public_key.der");
}

Bytes FromHex(std::string_view hex)
{
    const auto nibble = [](char c) -> std::uint8_t {
        if ((c >= '0') && (c <= '9'))
        {
            return static_cast<std::uint8_t>(c - '0');
        }
        return static_cast<std::uint8_t>((c - 'A') + 10);
    };
    Bytes bytes;
    for (std::size_t i{0U}; (i + 1U) < hex.size(); i += 2U)
    {
        bytes.push_back(static_cast<std::uint8_t>((nibble(hex[i]) << 4U) | nibble(hex[i + 1U])));
    }
    return bytes;
}

Bytes Concat(std::initializer_list<Bytes> parts)
{
    Bytes out;
    for (const auto& part : parts)
    {
        out.insert(out.end(), part.begin(), part.end());
    }
    return out;
}

Bytes Uncompressed(const Bytes& x, const Bytes& y)
{
    return Concat({Bytes{0x04U}, x, y});
}

Bytes Compressed(const Bytes& x, const Bytes& y)
{
    return Concat({Bytes{static_cast<std::uint8_t>(0x02U | (y.back() & 0x01U))}, x});
}

/// Per-curve SEC1 ECPrivateKey framing: header up to the scalar and the [0] named-curve OID.
struct Sec1Frame
{
    Bytes header;
    Bytes curve_oid;
};

const Sec1Frame& FrameFor(std::size_t field_size)
{
    static const Sec1Frame kP256{{0x30U, 0x31U, 0x02U, 0x01U, 0x01U, 0x04U, 0x20U},
                                 {0xA0U, 0x0AU, 0x06U, 0x08U, 0x2AU, 0x86U, 0x48U, 0xCEU, 0x3DU, 0x03U, 0x01U, 0x07U}};
    static const Sec1Frame kP384{{0x30U, 0x3EU, 0x02U, 0x01U, 0x01U, 0x04U, 0x30U},
                                 {0xA0U, 0x07U, 0x06U, 0x05U, 0x2BU, 0x81U, 0x04U, 0x00U, 0x22U}};
    static const Sec1Frame kP521{{0x30U, 0x50U, 0x02U, 0x01U, 0x01U, 0x04U, 0x42U},
                                 {0xA0U, 0x07U, 0x06U, 0x05U, 0x2BU, 0x81U, 0x04U, 0x00U, 0x23U}};
    return (field_size == 32U) ? kP256 : ((field_size == 48U) ? kP384 : kP521);
}

/// SEC1 ECPrivateKey DER without the optional public key; import recomputes the point.
Bytes Sec1PrivateKey(const Bytes& scalar)
{
    const auto& frame = FrameFor(scalar.size());
    return Concat({frame.header, scalar, frame.curve_oid});
}

/// RFC 5903 Section 8 test vectors: i/r are the private scalars, gi/gr the public points, girx the secret.
struct EcdhKat
{
    std::string_view key_algorithm;
    std::string_view agreement_algorithm;
    std::string_view i;
    std::string_view gix;
    std::string_view giy;
    std::string_view r;
    std::string_view grx;
    std::string_view gry;
    std::string_view girx;
};

constexpr EcdhKat kRfc5903Vectors[] = {
    {"ECDSA-P256",
     "ECDH-P256",
     "C88F01F510D9AC3F70A292DAA2316DE544E9AAB8AFE84049C62A9C57862D1433",
     "DAD0B65394221CF9B051E1FECA5787D098DFE637FC90B9EF945D0C3772581180",
     "5271A0461CDB8252D61F1C456FA3E59AB1F45B33ACCF5F58389E0577B8990BB3",
     "C6EF9C5D78AE012A011164ACB397CE2088685D8F06BF9BE0B283AB46476BEE53",
     "D12DFB5289C8D4F81208B70270398C342296970A0BCCB74C736FC7554494BF63",
     "56FBF3CA366CC23E8157854C13C58D6AAC23F046ADA30F8353E74F33039872AB",
     "D6840F6B42F6EDAFD13116E0E12565202FEF8E9ECE7DCE03812464D04B9442DE"},
    {"ECDSA-P384",
     "ECDH-P384",
     "099F3C7034D4A2C699884D73A375A67F7624EF7C6B3C0F160647B67414DCE655E35B538041E649EE3FAEF896783AB194",
     "667842D7D180AC2CDE6F74F37551F55755C7645C20EF73E31634FE72B4C55EE6DE3AC808ACB4BDB4C88732AEE95F41AA",
     "9482ED1FC0EEB9CAFC4984625CCFC23F65032149E0E144ADA024181535A0F38EEB9FCFF3C2C947DAE69B4C634573A81C",
     "41CB0779B4BDB85D47846725FBEC3C9430FAB46CC8DC5060855CC9BDA0AA2942E0308312916B8ED2960E4BD55A7448FC",
     "E558DBEF53EECDE3D3FCCFC1AEA08A89A987475D12FD950D83CFA41732BC509D0D1AC43A0336DEF96FDA41D0774A3571",
     "DCFBEC7AACF3196472169E838430367F66EEBE3C6E70C416DD5F0C68759DD1FFF83FA40142209DFF5EAAD96DB9E6386C",
     "11187331C279962D93D604243FD592CB9D0A926F422E47187521287E7156C5C4D603135569B9E9D09CF5D4A270F59746"},
    {"ECDSA-P521",
     "ECDH-P521",
     "0037ADE9319A89F4DABDB3EF411AACCCA5123C61ACAB57B5393DCE47608172A095AA85A30FE1C2952C6771D937BA9777F5957B2639BAB0"
     "72462F68C27A57382D4A52",
     "0015417E84DBF28C0AD3C278713349DC7DF153C897A1891BD98BAB4357C9ECBEE1E3BF42E00B8E380AEAE57C2D107564941885942AF5A7"
     "F4601723C4195D176CED3E",
     "017CAE20B6641D2EEB695786D8C946146239D099E18E1D5A514C739D7CB4A10AD8A788015AC405D7799DC75E7B7D5B6CF2261A6A7F1507"
     "438BF01BEB6CA3926F9582",
     "0145BA99A847AF43793FDD0E872E7CDFA16BE30FDC780F97BCCC3F078380201E9C677D600B343757A3BDBF2A3163E4C2F869CCA7458AA4"
     "A4EFFC311F5CB151685EB9",
     "00D0B3975AC4B799F5BEA16D5E13E9AF971D5E9B984C9F39728B5E5739735A219B97C356436ADC6E95BB0352F6BE64A6C2912D4EF2D043"
     "3CED2B6171640012D9460F",
     "015C68226383956E3BD066E797B623C27CE0EAC2F551A10C2C724D9852077B87220B6536C5C408A1D2AEBB8E86D678AE49CB57091F4732"
     "296579AB44FCD17F0FC56A",
     "01144C7D79AE6956BC8EDB8E7C787C4521CB086FA64407F97894E5E6B2D79B04D1427E73CA4BAA240A34786859810C06B3C715A3A8CC31"
     "51F2BEE417996D19F3DDEA"},
};

struct EcdhTestCurve
{
    std::string_view key_algorithm;
    std::string_view agreement_algorithm;
    std::string_view public_der_path;
    std::size_t raw_size;
};

constexpr EcdhTestCurve kEcdhTestCurves[] = {
    {"ECDSA-P256", "ECDH-P256", "/P256-SHA256/siggen_public_key.der", 65U},
    {"ECDSA-P384", "ECDH-P384", "/P384-SHA512/siggen_public_key.der", 97U},
    {"ECDSA-P521", "ECDH-P521", "/P521-SHA512/siggen_public_key.der", 133U},
};

/// Copies the raw secret owned by @p handler, or an empty vector when it holds none.
Bytes SecretBytes(const km::IKeyHandler::Sptr& handler)
{
    const auto secret = std::static_pointer_cast<openssl::OpenSslKeyHandler>(handler);
    std::size_t size{0U};
    const auto* bytes = secret->GetRawKeyBytes(size);
    return (bytes == nullptr) ? Bytes{} : Bytes(bytes, bytes + size);
}
}  // namespace

class OpenSslKeyAgreementTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        m_factory = std::make_shared<openssl::OpenSslKeyFactory>(kProviderId);
    }

    score::crypto::Expected<km::IKeyHandler::Sptr, Error> Import(std::string_view row,
                                                                 const Bytes& der,
                                                                 Permission permissions,
                                                                 Format format = Format::kDer)
    {
        km::KeyImportRequest import{};
        import.algorithm = Row(row);
        import.key_data = der.data();
        import.key_data_size = der.size();
        import.format = format;
        import.permissions = permissions;
        return m_factory->ImportKey(import);
    }

    static km::KeyAgreeRequest MakeRequest(const km::IKeyHandler::Sptr& local,
                                           std::string_view agreement,
                                           const Bytes& peer,
                                           Format format = Format::kRaw)
    {
        km::KeyAgreeRequest request{};
        request.private_key = local->GetHandle();
        request.private_key_handler = local.get();
        request.agreement_algorithm = Row(agreement);
        request.peer_public_key = peer.data();
        request.peer_public_key_size = peer.size();
        request.public_key_format = format;
        request.permissions = Permission::kDerive;
        return request;
    }

    std::shared_ptr<openssl::OpenSslKeyFactory> m_factory;
};

// ============================================================================
// Mechanism support
// ============================================================================

TEST(OpenSslKeyAgreementSupportTest, OnlyEcdhRowsAreAgreementMechanisms)
{
    for (const auto& row : score::crypto::kAlgorithmCatalog)
    {
        const bool expected = (row.name == "ECDH-P256") || (row.name == "ECDH-P384") || (row.name == "ECDH-P521");
        EXPECT_EQ(openssl::IsEcdhSupported(row), expected) << row.name;
        EXPECT_FALSE(openssl::IsEcKeySupported(row) && expected) << "agreement rows are not key rows: " << row.name;
    }
    EXPECT_FALSE(openssl::IsEcdhSupported(score::crypto::AlgorithmDescriptor{}));
    auto no_curve = Row("ECDH-P256");
    no_curve.curve = score::crypto::EccCurve::kNone;
    EXPECT_FALSE(openssl::IsEcdhSupported(no_curve));
}

TEST(OpenSslKeyAgreementSupportTest, UnknownMechanismNamesAreNotInTheCatalog)
{
    for (const auto* name : {"", "ECDH", "ECDH-P256-extra", "ecdh-p256", "X25519"})
    {
        EXPECT_FALSE(score::crypto::GetAlgorithmDescriptor(name).has_value()) << name;
    }
}

TEST(OpenSslKeyAgreementSupportTest, KeySupportRequiresAnEcKeyOnTheAgreementCurve)
{
    for (const auto& agreement : kEcdhTestCurves)
    {
        for (const auto& key : kEcdhTestCurves)
        {
            EXPECT_EQ(openssl::IsEcdhKeySupported(Row(agreement.agreement_algorithm), Row(key.key_algorithm)),
                      agreement.key_algorithm == key.key_algorithm);
        }
        EXPECT_FALSE(openssl::IsEcdhKeySupported(Row(agreement.agreement_algorithm), Row("ECDSA-P256-SHA256")));
        EXPECT_FALSE(openssl::IsEcdhKeySupported(Row(agreement.agreement_algorithm), Row("RSA-2048")));
        EXPECT_FALSE(openssl::IsEcdhKeySupported(Row(agreement.agreement_algorithm), Row("Ed25519")));
        EXPECT_FALSE(openssl::IsEcdhKeySupported(Row(agreement.agreement_algorithm), Row("AES-256")));
        EXPECT_FALSE(
            openssl::IsEcdhKeySupported(Row(agreement.agreement_algorithm), Row(agreement.agreement_algorithm)));
    }
    EXPECT_FALSE(openssl::IsEcdhKeySupported(Row("ECDSA-P256"), Row("ECDSA-P256")));
}

TEST_F(OpenSslKeyAgreementTest, IsEcKeyOnCurveChecksFamilyAndCurve)
{
    km::KeyGenerationRequest generate{};
    generate.algorithm = Row("ECDSA-P256");
    generate.permissions = Permission::kAgree;
    const auto ec = m_factory->GenerateKey(generate);
    ASSERT_TRUE(ec.has_value());
    const auto* ec_pkey = std::static_pointer_cast<openssl::OpenSslKeyHandler>(ec.value())->GetPkey();
    ASSERT_NE(ec_pkey, nullptr);

    EXPECT_TRUE(openssl::IsEcKeyOnCurve(ec_pkey, Row("ECDSA-P256")));
    EXPECT_TRUE(openssl::IsEcKeyOnCurve(ec_pkey, Row("ECDH-P256")));
    EXPECT_FALSE(openssl::IsEcKeyOnCurve(ec_pkey, Row("ECDSA-P384")));
    EXPECT_FALSE(openssl::IsEcKeyOnCurve(ec_pkey, Row("ECDH-P521")));
    EXPECT_FALSE(openssl::IsEcKeyOnCurve(nullptr, Row("ECDSA-P256")));
    auto no_curve = Row("ECDSA-P256");
    no_curve.curve = score::crypto::EccCurve::kNone;
    EXPECT_FALSE(openssl::IsEcKeyOnCurve(ec_pkey, no_curve));

    generate.algorithm = Row("Ed25519");
    generate.permissions = Permission::kSign;
    const auto ed = m_factory->GenerateKey(generate);
    ASSERT_TRUE(ed.has_value());
    const auto* ed_pkey = std::static_pointer_cast<openssl::OpenSslKeyHandler>(ed.value())->GetPkey();
    EXPECT_FALSE(openssl::IsEcKeyOnCurve(ed_pkey, Row("ECDSA-P256")));
}

// ============================================================================
// Known-answer tests (RFC 5903)
// ============================================================================

class OpenSslEcdhKatTest : public OpenSslKeyAgreementTest, public ::testing::WithParamInterface<EcdhKat>
{
  protected:
    km::IKeyHandler::Sptr ImportScalar(std::string_view scalar_hex)
    {
        auto key = Import(GetParam().key_algorithm, Sec1PrivateKey(FromHex(scalar_hex)), Permission::kAgree);
        EXPECT_TRUE(key.has_value());
        return key.has_value() ? key.value() : nullptr;
    }

    Bytes Agree(const km::IKeyHandler::Sptr& local, const Bytes& peer)
    {
        const auto result = m_factory->AgreeKey(MakeRequest(local, GetParam().agreement_algorithm, peer));
        EXPECT_TRUE(result.has_value());
        return result.has_value() ? SecretBytes(result.value()) : Bytes{};
    }
};

TEST_P(OpenSslEcdhKatTest, BothDirectionsMatchTheVectorForUncompressedAndCompressedPeers)
{
    const auto initiator = ImportScalar(GetParam().i);
    const auto responder = ImportScalar(GetParam().r);
    ASSERT_NE(initiator, nullptr);
    ASSERT_NE(responder, nullptr);
    const auto gix = FromHex(GetParam().gix);
    const auto giy = FromHex(GetParam().giy);
    const auto grx = FromHex(GetParam().grx);
    const auto gry = FromHex(GetParam().gry);
    const auto expected = FromHex(GetParam().girx);

    EXPECT_EQ(Agree(initiator, Uncompressed(grx, gry)), expected);
    EXPECT_EQ(Agree(initiator, Compressed(grx, gry)), expected);
    EXPECT_EQ(Agree(responder, Uncompressed(gix, giy)), expected);
    EXPECT_EQ(Agree(responder, Compressed(gix, giy)), expected);
}

TEST_P(OpenSslEcdhKatTest, DerPeerMatchesTheVector)
{
    const auto initiator = ImportScalar(GetParam().i);
    ASSERT_NE(initiator, nullptr);
    const auto responder_public = Import(GetParam().key_algorithm,
                                         Uncompressed(FromHex(GetParam().grx), FromHex(GetParam().gry)),
                                         Permission::kVerify,
                                         Format::kRaw);
    ASSERT_TRUE(responder_public.has_value());
    auto* pkey = std::static_pointer_cast<openssl::OpenSslKeyHandler>(responder_public.value())->GetPkey();
    ASSERT_NE(pkey, nullptr);
    unsigned char* der_bytes{nullptr};
    const int der_size = i2d_PUBKEY(pkey, &der_bytes);
    ASSERT_GT(der_size, 0);
    const Bytes der(der_bytes, der_bytes + der_size);
    OPENSSL_free(der_bytes);

    const auto result =
        m_factory->AgreeKey(MakeRequest(initiator, GetParam().agreement_algorithm, der, Format::kDer));
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(SecretBytes(result.value()), FromHex(GetParam().girx));
}

INSTANTIATE_TEST_SUITE_P(Rfc5903, OpenSslEcdhKatTest, ::testing::ValuesIn(kRfc5903Vectors));

TEST_F(OpenSslKeyAgreementTest, P521SecretKeepsTheLeadingZeroOfTheFieldElement)
{
    // Scalar 1 times the RFC 5903 initiator point is that point, whose X starts with 0x00.
    Bytes one(66U, 0x00U);
    one.back() = 0x01U;
    const auto local = Import("ECDSA-P521", Sec1PrivateKey(one), Permission::kAgree | Permission::kExport);
    ASSERT_TRUE(local.has_value());

    // The imported key's public point is the generator G (X starts 0x00 0xC6).
    const auto generator = m_factory->ExportKey(local.value()->GetHandle(), Format::kRaw);
    ASSERT_TRUE(generator.has_value());
    ASSERT_EQ(generator.value().bytes.size(), 133U);
    ASSERT_EQ(generator.value().bytes[1U], 0x00U);
    ASSERT_EQ(generator.value().bytes[2U], 0xC6U);

    const auto& kat = kRfc5903Vectors[2];
    const auto gix = FromHex(kat.gix);
    const auto agreement =
        m_factory->AgreeKey(MakeRequest(local.value(), "ECDH-P521", Uncompressed(gix, FromHex(kat.giy))));
    ASSERT_TRUE(agreement.has_value());
    const auto secret = SecretBytes(agreement.value());
    ASSERT_EQ(secret.size(), 66U);
    EXPECT_EQ(secret[0U], 0x00U);
    EXPECT_EQ(secret, gix);
}

// ============================================================================
// Per-curve ownership, encoding and validation tests
// ============================================================================

class OpenSslEcdhValidationTest : public OpenSslKeyAgreementTest, public ::testing::WithParamInterface<EcdhTestCurve>
{
  protected:
    score::crypto::Expected<km::IKeyHandler::Sptr, Error> GenerateAgreementKey()
    {
        km::KeyGenerationRequest generate{};
        generate.algorithm = Row(GetParam().key_algorithm);
        generate.permissions = Permission::kAgree;
        generate.public_key_permissions = Permission::kExport;
        return m_factory->GenerateKey(generate);
    }

    km::KeyAgreeRequest MakeRequest(const km::IKeyHandler::Sptr& local, const Bytes& peer, Format format = Format::kRaw)
    {
        return OpenSslKeyAgreementTest::MakeRequest(local, GetParam().agreement_algorithm, peer, format);
    }

    score::crypto::Expected<openssl::EvpPkeyPtr, Error> Parse(const Bytes& data, Format format = Format::kRaw)
    {
        return openssl::ParseEcPublicKey(Row(GetParam().key_algorithm), data.data(), data.size(), format);
    }

    std::size_t FieldSize() const
    {
        return (GetParam().raw_size - 1U) / 2U;
    }

    /// A live local key plus the raw public point of a separate remote key.
    void PrepareLocalAndPeer()
    {
        auto local = GenerateAgreementKey();
        auto remote = GenerateAgreementKey();
        ASSERT_TRUE(local.has_value());
        ASSERT_TRUE(remote.has_value());
        const auto peer = m_factory->ExportKey(remote.value()->GetHandle(), Format::kRaw);
        ASSERT_TRUE(peer.has_value());
        m_local = local.value();
        m_peer = peer.value().bytes;
    }

    km::IKeyHandler::Sptr m_local;
    Bytes m_peer;
};

TEST_P(OpenSslEcdhValidationTest, BothPartiesDeriveTheSameOwnedRawSecret)
{
    auto local = GenerateAgreementKey();
    auto remote = GenerateAgreementKey();
    ASSERT_TRUE(local.has_value());
    ASSERT_TRUE(remote.has_value());
    const auto peer = m_factory->ExportKey(remote.value()->GetHandle(), Format::kRaw);
    const auto local_public = m_factory->ExportKey(local.value()->GetHandle(), Format::kRaw);
    ASSERT_TRUE(peer.has_value());
    ASSERT_TRUE(local_public.has_value());
    ASSERT_EQ(peer.value().bytes.size(), GetParam().raw_size);

    auto request = MakeRequest(local.value(), peer.value().bytes);
    request.public_key_format.reset();  // Omitted format must default to raw.
    const auto decoded = Parse(peer.value().bytes);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_NE(decoded.value().get(), nullptr);
    const auto agreement = m_factory->AgreeKey(request);
    ASSERT_TRUE(agreement.has_value());

    const auto reverse_request = MakeRequest(remote.value(), local_public.value().bytes);
    const auto reverse_agreement = m_factory->AgreeKey(reverse_request);
    ASSERT_TRUE(reverse_agreement.has_value());

    const auto secret = std::static_pointer_cast<openssl::OpenSslKeyHandler>(agreement.value());
    const auto reverse_secret = std::static_pointer_cast<openssl::OpenSslKeyHandler>(reverse_agreement.value());
    const auto& handle = secret->GetHandle();
    EXPECT_EQ(handle.provider_id, kProviderId);
    EXPECT_EQ(secret->GetProviderId(), kProviderId);
    EXPECT_NE(handle.opaque_id, 0U);
    EXPECT_EQ(handle.key_size, FieldSize());
    EXPECT_FALSE(handle.is_asymmetric);
    EXPECT_EQ(handle.permissions, Permission::kDerive);
    EXPECT_FALSE(handle.public_key_permissions.has_value());
    EXPECT_EQ(handle.algorithm.id, score::crypto::Algorithm::kSharedSecret);
    EXPECT_EQ(handle.algorithm.name, "SHARED-SECRET");
    EXPECT_EQ(handle.algorithm.category, score::crypto::AlgorithmCategory::kKey);
    EXPECT_EQ(handle.algorithm.key_type, score::crypto::KeyType::kSecret);
    EXPECT_EQ(secret->GetPkey(), nullptr);
    const auto denied_export = secret->Export();
    ASSERT_FALSE(denied_export.has_value());
    EXPECT_EQ(denied_export.error(), Error::kKeyNotExportable);

    // Neither public-key export route may turn a shared-secret handle into raw output.
    EXPECT_FALSE(m_factory->ExportKey(handle, Format::kRaw).has_value());
    EXPECT_FALSE(m_factory->GetExportKeySize(handle, Format::kRaw).has_value());

    // A successful agreement does not relax peer validation.
    request.peer_public_key_size -= 1U;
    const auto truncated = m_factory->AgreeKey(request);
    ASSERT_FALSE(truncated.has_value());
    EXPECT_EQ(truncated.error(), Error::kInvalidFormat);

    // The secret allocation must not borrow either input key or the factory.
    EXPECT_TRUE(local.value()->Release().has_value());
    EXPECT_TRUE(remote.value()->Release().has_value());
    m_factory.reset();
    std::size_t size{0U};
    std::size_t reverse_size{0U};
    const auto* bytes = secret->GetRawKeyBytes(size);
    const auto* reverse_bytes = reverse_secret->GetRawKeyBytes(reverse_size);
    ASSERT_NE(bytes, nullptr);
    ASSERT_NE(reverse_bytes, nullptr);
    ASSERT_EQ(size, FieldSize());
    ASSERT_EQ(reverse_size, size);
    EXPECT_NE(bytes, reverse_bytes);
    EXPECT_EQ(std::memcmp(bytes, reverse_bytes, size), 0);

    EXPECT_TRUE(secret->Release().has_value());
    EXPECT_TRUE(secret->Release().has_value());  // Idempotent release.
    EXPECT_EQ(secret->GetRawKeyBytes(size), nullptr);
    EXPECT_EQ(size, 0U);
    EXPECT_NE(reverse_secret->GetRawKeyBytes(reverse_size), nullptr);
    EXPECT_EQ(reverse_size, FieldSize());
}

TEST_P(OpenSslEcdhValidationTest, DerRawAndCompressedPeersProduceTheSameSecret)
{
    const auto der = ReadVector(GetParam().public_der_path);
    ASSERT_FALSE(der.empty());
    const auto remote = Import(GetParam().key_algorithm, der, Permission::kExport);
    ASSERT_TRUE(remote.has_value());
    const auto raw = m_factory->ExportKey(remote.value()->GetHandle(), Format::kRaw);
    ASSERT_TRUE(raw.has_value());
    const auto& point = raw.value().bytes;
    const Bytes x(point.begin() + 1, point.begin() + 1 + static_cast<std::ptrdiff_t>(FieldSize()));
    const Bytes y(point.begin() + 1 + static_cast<std::ptrdiff_t>(FieldSize()), point.end());
    const auto compressed = Compressed(x, y);
    ASSERT_EQ(compressed.size(), FieldSize() + 1U);
    auto local = GenerateAgreementKey();
    ASSERT_TRUE(local.has_value());

    const auto raw_secret = m_factory->AgreeKey(MakeRequest(local.value(), point));
    ASSERT_TRUE(raw_secret.has_value());
    const auto compressed_secret = m_factory->AgreeKey(MakeRequest(local.value(), compressed));
    ASSERT_TRUE(compressed_secret.has_value());
    auto der_request = MakeRequest(local.value(), der, Format::kDer);
    der_request.output_algorithm = Row("SHARED-SECRET");
    const auto der_secret = m_factory->AgreeKey(der_request);
    ASSERT_TRUE(der_secret.has_value());

    const auto expected = SecretBytes(raw_secret.value());
    ASSERT_EQ(expected.size(), FieldSize());
    EXPECT_EQ(SecretBytes(compressed_secret.value()), expected);
    EXPECT_EQ(SecretBytes(der_secret.value()), expected);
}

TEST_P(OpenSslEcdhValidationTest, RejectsKdfAndNonRawOutputDescriptors)
{
    PrepareLocalAndPeer();
    auto request = MakeRequest(m_local, m_peer);
    request.kdf = score::crypto::KdfParameters{};
    const auto kdf = m_factory->AgreeKey(request);
    ASSERT_FALSE(kdf.has_value());
    EXPECT_EQ(kdf.error(), Error::kUnsupportedOperation);
    request.kdf.reset();

    for (const auto name : {"AES-256", "HMAC-SHA256", "ECDSA-P256", "ECDH-P256"})
    {
        request.output_algorithm = Row(name);
        const auto output = m_factory->AgreeKey(request);
        ASSERT_FALSE(output.has_value());
        EXPECT_EQ(output.error(), Error::kUnsupportedAlgorithm) << name;
    }
    for (const auto bits : {0U, 256U})
    {
        request.output_algorithm = Row("SHARED-SECRET");
        request.output_algorithm.key_bits = static_cast<std::uint16_t>(bits);
        request.output_algorithm.mode = score::crypto::CipherMode::kCbc;
        const auto inconsistent = m_factory->AgreeKey(request);
        ASSERT_FALSE(inconsistent.has_value());
        EXPECT_EQ(inconsistent.error(), Error::kUnsupportedAlgorithm);
    }
    request.output_algorithm = {};
    request.output_algorithm.key_bits = 256U;
    const auto partial = m_factory->AgreeKey(request);
    ASSERT_FALSE(partial.has_value());
    EXPECT_EQ(partial.error(), Error::kUnsupportedAlgorithm);
}

TEST_P(OpenSslEcdhValidationTest, RejectsMissingOrWrongCategoryAgreementRows)
{
    PrepareLocalAndPeer();
    auto request = MakeRequest(m_local, m_peer);
    request.agreement_algorithm = score::crypto::AlgorithmDescriptor{};
    auto result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    for (const auto name : {"ECDSA-P256-SHA256", "ECDSA-P384", "AES-256", "SHARED-SECRET", "Ed25519"})
    {
        request.agreement_algorithm = Row(name);
        result = m_factory->AgreeKey(request);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), Error::kUnsupportedAlgorithm) << name;
    }
}

TEST_P(OpenSslEcdhValidationTest, RejectsInvalidProviderPermissionsAndLocalCurve)
{
    PrepareLocalAndPeer();
    const auto original = m_local->GetHandle();
    auto request = MakeRequest(m_local, m_peer);
    request.private_key.provider_id = common::kInvalidProviderId;
    auto result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kCrossProviderIncompatible);

    request.private_key = original;
    request.private_key.provider_id = static_cast<common::ProviderId>(kProviderId + 1U);
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kCrossProviderIncompatible);

    request.private_key = original;
    request.private_key.is_asymmetric = false;
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kIncompatibleKeyType);

    request.private_key = original;
    request.private_key.opaque_id = 0U;
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    request.private_key = original;
    request.private_key.permissions = Permission::kSign;
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kKeyOperationNotPermitted);

    request.private_key = original;
    request.permissions = static_cast<Permission>(~static_cast<std::uint32_t>(Permission::kAll));
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    // Local key row on another curve than the agreement row.
    request.permissions = Permission::kDerive;
    const auto& other = GetParam().key_algorithm == "ECDSA-P256" ? kEcdhTestCurves[1] : kEcdhTestCurves[0];
    request.private_key.algorithm = Row(other.key_algorithm);
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kUnsupportedAlgorithm);

    // Metadata consistent with itself but not with the native key.
    request.agreement_algorithm = Row(other.agreement_algorithm);
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kIncompatibleKeyType);
}

TEST_P(OpenSslEcdhValidationTest, RejectsAPeerKeyEqualToTheLocalKey)
{
    auto local = GenerateAgreementKey();
    ASSERT_TRUE(local.has_value());
    const auto own = m_factory->ExportKey(local.value()->GetHandle(), Format::kRaw);
    ASSERT_TRUE(own.has_value());
    const auto result = m_factory->AgreeKey(MakeRequest(local.value(), own.value().bytes));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);
}

TEST_P(OpenSslEcdhValidationTest, RejectsPeerOnAnotherCurve)
{
    PrepareLocalAndPeer();
    const auto& other = GetParam().key_algorithm == "ECDSA-P256" ? kEcdhTestCurves[1] : kEcdhTestCurves[0];
    const auto other_der = ReadVector(other.public_der_path);
    const auto result = m_factory->AgreeKey(MakeRequest(m_local, other_der, Format::kDer));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kIncompatibleKeyType);
}

TEST_P(OpenSslEcdhValidationTest, RawPeerRejectsOffCurvePointsWrongLengthsAndEncodingTags)
{
    Bytes point(GetParam().raw_size, 0U);
    point[0] = 0x04U;  // (0, 0) is not on any of the supported curves.
    const auto off_curve = Parse(point);
    ASSERT_FALSE(off_curve.has_value());
    EXPECT_EQ(off_curve.error(), Error::kInvalidFormat);

    // Only 0x04 matches the uncompressed length; hybrid 0x06/0x07 are refused.
    for (const auto tag : {0x00U, 0x01U, 0x02U, 0x03U, 0x05U, 0x06U, 0x07U, 0xFFU})
    {
        point[0] = static_cast<std::uint8_t>(tag);
        const auto wrong_tag = Parse(point);
        ASSERT_FALSE(wrong_tag.has_value()) << tag;
        EXPECT_EQ(wrong_tag.error(), Error::kInvalidFormat) << tag;
    }
    for (const auto size : {GetParam().raw_size - 1U, GetParam().raw_size + 1U})
    {
        Bytes resized(size, 0x11U);
        resized[0] = 0x04U;
        const auto wrong_size = Parse(resized);
        ASSERT_FALSE(wrong_size.has_value());
        EXPECT_EQ(wrong_size.error(), Error::kInvalidFormat);
    }
    const auto tag_only = Parse(Bytes{0x04U});
    ASSERT_FALSE(tag_only.has_value());
    EXPECT_EQ(tag_only.error(), Error::kInvalidFormat);
}

TEST_P(OpenSslEcdhValidationTest, CompressedPeerRejectsWrongLengthsTagsAndInvalidX)
{
    PrepareLocalAndPeer();
    const Bytes x(m_peer.begin() + 1, m_peer.begin() + 1 + static_cast<std::ptrdiff_t>(FieldSize()));
    const Bytes y(m_peer.begin() + 1 + static_cast<std::ptrdiff_t>(FieldSize()), m_peer.end());
    auto compressed = Compressed(x, y);
    ASSERT_TRUE(Parse(compressed).has_value());

    // The opposite parity names the negated point, which is still valid.
    compressed[0] ^= 0x01U;
    ASSERT_TRUE(Parse(compressed).has_value());
    compressed[0] ^= 0x01U;

    for (const auto tag : {0x00U, 0x04U, 0x06U, 0x07U})
    {
        auto wrong = compressed;
        wrong[0] = static_cast<std::uint8_t>(tag);
        const auto wrong_tag = Parse(wrong);
        ASSERT_FALSE(wrong_tag.has_value()) << tag;
        EXPECT_EQ(wrong_tag.error(), Error::kInvalidFormat) << tag;
    }

    auto shorter = compressed;
    shorter.pop_back();
    auto longer = compressed;
    longer.push_back(0x00U);
    for (const auto& wrong_size : {shorter, longer})
    {
        const auto result = Parse(wrong_size);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), Error::kInvalidFormat);
    }

    // X = 2^n - 1 exceeds every supported field prime.
    Bytes too_large(FieldSize() + 1U, 0xFFU);
    too_large[0] = 0x02U;
    const auto beyond_prime = Parse(too_large);
    ASSERT_FALSE(beyond_prime.has_value());
    EXPECT_EQ(beyond_prime.error(), Error::kInvalidFormat);

    // A compressed peer that fails decoding is also refused by AgreeKey.
    const auto agreement = m_factory->AgreeKey(MakeRequest(m_local, too_large));
    ASSERT_FALSE(agreement.has_value());
    EXPECT_EQ(agreement.error(), Error::kInvalidFormat);
}

TEST_P(OpenSslEcdhValidationTest, DerPeerAcceptsOnlyACompleteSpkiOnTheExpectedCurve)
{
    auto der = ReadVector(GetParam().public_der_path);
    ASSERT_FALSE(der.empty());
    const auto decoded = Parse(der, Format::kDer);
    ASSERT_TRUE(decoded.has_value());
    EXPECT_NE(decoded.value().get(), nullptr);

    auto truncated = der;
    truncated.pop_back();
    const auto short_der = Parse(truncated, Format::kDer);
    ASSERT_FALSE(short_der.has_value());
    EXPECT_EQ(short_der.error(), Error::kInvalidFormat);

    der.push_back(0x00U);
    const auto trailing = Parse(der, Format::kDer);
    ASSERT_FALSE(trailing.has_value());
    EXPECT_EQ(trailing.error(), Error::kInvalidFormat);

    const auto other_curve =
        (GetParam().key_algorithm == "ECDSA-P256") ? ReadVector(kEcdhTestCurves[1].public_der_path) : ReadP256SpkiDer();
    const auto mismatch = Parse(other_curve, Format::kDer);
    ASSERT_FALSE(mismatch.has_value());
    EXPECT_EQ(mismatch.error(), Error::kIncompatibleKeyType);
}

TEST_P(OpenSslEcdhValidationTest, DerPeerRejectsExplicitCurveParameters)
{
    const auto named = ReadVector(GetParam().public_der_path);
    const unsigned char* cursor = named.data();
    EVP_PKEY* raw_pkey = d2i_PUBKEY(nullptr, &cursor, static_cast<long>(named.size()));
    ASSERT_NE(raw_pkey, nullptr);
    const openssl::EvpPkeyPtr pkey{raw_pkey};
    ASSERT_EQ(EVP_PKEY_set_utf8_string_param(pkey.get(), OSSL_PKEY_PARAM_EC_ENCODING, "explicit"), 1);
    unsigned char* der_bytes{nullptr};
    const int der_size = i2d_PUBKEY(pkey.get(), &der_bytes);
    ASSERT_GT(der_size, 0);
    const Bytes explicit_der(der_bytes, der_bytes + der_size);
    OPENSSL_free(der_bytes);
    ASSERT_NE(explicit_der, named);

    const auto result = Parse(explicit_der, Format::kDer);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidFormat);
}

TEST_P(OpenSslEcdhValidationTest, DerPeerRejectsPrivateKeysAndOtherKeyFamilies)
{
    const auto private_input = Parse(ReadP256Pkcs8Der(), Format::kDer);
    ASSERT_FALSE(private_input.has_value());
    EXPECT_EQ(private_input.error(), Error::kInvalidFormat);

    for (const auto& other_key : {ReadEd25519SpkiDer(), ReadRsa2048SpkiDer()})
    {
        const auto wrong_family = Parse(other_key, Format::kDer);
        ASSERT_FALSE(wrong_family.has_value());
        EXPECT_EQ(wrong_family.error(), Error::kIncompatibleKeyType);
    }
}

TEST_P(OpenSslEcdhValidationTest, DerPeerRejectsMalformedAndOversizedInput)
{
    const Bytes garbage{0x30U};
    const auto malformed = Parse(garbage, Format::kDer);
    ASSERT_FALSE(malformed.has_value());
    EXPECT_EQ(malformed.error(), Error::kInvalidFormat);

    // Rejected before OpenSSL reads the one-byte buffer.
    const auto oversized = openssl::ParseEcPublicKey(
        Row(GetParam().key_algorithm), garbage.data(), std::numeric_limits<std::size_t>::max(), Format::kDer);
    ASSERT_FALSE(oversized.has_value());
    EXPECT_EQ(oversized.error(), Error::kInvalidArgument);
}

TEST_P(OpenSslEcdhValidationTest, PeerDecoderChecksInputFormatAndCurveBeforeDecoding)
{
    const Bytes point{0x04U};
    const auto row = Row(GetParam().key_algorithm);
    const auto null_input = openssl::ParseEcPublicKey(row, nullptr, point.size(), Format::kRaw);
    ASSERT_FALSE(null_input.has_value());
    EXPECT_EQ(null_input.error(), Error::kInvalidArgument);

    const auto empty_input = openssl::ParseEcPublicKey(row, point.data(), 0U, Format::kRaw);
    ASSERT_FALSE(empty_input.has_value());
    EXPECT_EQ(empty_input.error(), Error::kInvalidArgument);

    for (const auto format : {Format::kPem, static_cast<Format>(0xFFU)})
    {
        const auto unsupported_format = Parse(point, format);
        ASSERT_FALSE(unsupported_format.has_value());
        EXPECT_EQ(unsupported_format.error(), Error::kInvalidFormat);
    }

    auto no_curve = row;
    no_curve.curve = score::crypto::EccCurve::kNone;
    const auto unsupported_curve = openssl::ParseEcPublicKey(no_curve, point.data(), point.size(), Format::kRaw);
    ASSERT_FALSE(unsupported_curve.has_value());
    EXPECT_EQ(unsupported_curve.error(), Error::kUnsupportedAlgorithm);
}

TEST_P(OpenSslEcdhValidationTest, AgreeKeyRejectsUnsupportedPeerFormatsAndEmptyPeers)
{
    PrepareLocalAndPeer();
    auto request = MakeRequest(m_local, m_peer, Format::kPem);
    auto result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidFormat);

    request = MakeRequest(m_local, m_peer);
    request.peer_public_key = nullptr;
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    request = MakeRequest(m_local, m_peer);
    request.peer_public_key_size = 0U;
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    // DER bytes announced as raw are not a SEC1 point.
    const auto der = ReadVector(GetParam().public_der_path);
    result = m_factory->AgreeKey(MakeRequest(m_local, der, Format::kRaw));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidFormat);
}

INSTANTIATE_TEST_SUITE_P(AllCurves, OpenSslEcdhValidationTest, ::testing::ValuesIn(kEcdhTestCurves));

// ============================================================================
// Local key validation (corrupt, public-only and foreign keys)
// ============================================================================

TEST_F(OpenSslKeyAgreementTest, CorruptLocalKeyWithMismatchedPublicPointFailsAgreement)
{
    // SEC1 ECPrivateKey (P-256) whose [1] public key is the responder point, not i * G.
    const auto& kat = kRfc5903Vectors[0];
    const auto frame = FrameFor(32U);
    const Bytes public_field =
        Concat({Bytes{0xA1U, 0x44U, 0x03U, 0x42U, 0x00U}, Uncompressed(FromHex(kat.grx), FromHex(kat.gry))});
    const Bytes body =
        Concat({Bytes{0x02U, 0x01U, 0x01U, 0x04U, 0x20U}, FromHex(kat.i), frame.curve_oid, public_field});
    ASSERT_EQ(body.size(), 0x77U);
    const auto corrupt = Concat({Bytes{0x30U, 0x77U}, body});

    const auto local = Import("ECDSA-P256", corrupt, Permission::kAgree);
    ASSERT_TRUE(local.has_value()) << "import performs no pairwise check";
    const auto peer = Uncompressed(FromHex(kat.gix), FromHex(kat.giy));
    const auto result = m_factory->AgreeKey(MakeRequest(local.value(), "ECDH-P256", peer));
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kKeyAgreementFailed);
}

TEST_F(OpenSslKeyAgreementTest, PublicOnlyLocalKeyCannotAgree)
{
    const auto spki = ReadP256SpkiDer();
    const auto local = Import("ECDSA-P256", spki, Permission::kAgree);
    ASSERT_TRUE(local.has_value());
    const auto& kat = kRfc5903Vectors[0];
    const auto peer = Uncompressed(FromHex(kat.grx), FromHex(kat.gry));

    auto request = MakeRequest(local.value(), "ECDH-P256", peer);
    auto result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kKeyOperationNotPermitted);

    // Forged metadata still cannot use a key without a private scalar.
    request.private_key.permissions = Permission::kAgree;
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kKeyAgreementFailed);
}

TEST_F(OpenSslKeyAgreementTest, NativeKeyOfAnotherFamilyIsRejected)
{
    const auto& kat = kRfc5903Vectors[0];
    const auto peer = Uncompressed(FromHex(kat.grx), FromHex(kat.gry));
    for (const auto* family : {"Ed25519", "RSA-2048"})
    {
        km::KeyGenerationRequest generate{};
        generate.algorithm = Row(family);
        generate.permissions = Permission::kSign;
        const auto key = m_factory->GenerateKey(generate);
        ASSERT_TRUE(key.has_value()) << family;

        auto request = MakeRequest(key.value(), "ECDH-P256", peer);
        request.private_key.algorithm = Row("ECDSA-P256");
        request.private_key.permissions = Permission::kAgree;
        const auto result = m_factory->AgreeKey(request);
        ASSERT_FALSE(result.has_value()) << family;
        EXPECT_EQ(result.error(), Error::kIncompatibleKeyType) << family;
    }
}

TEST_F(OpenSslKeyAgreementTest, AgreementRowsAreNotKeyRows)
{
    km::KeyGenerationRequest generate{};
    generate.algorithm = Row("ECDH-P256");
    generate.permissions = Permission::kAgree;
    const auto generated = m_factory->GenerateKey(generate);
    ASSERT_FALSE(generated.has_value());
    EXPECT_EQ(generated.error(), Error::kUnsupportedAlgorithm);

    const auto imported = Import("ECDH-P256", ReadP256Pkcs8Der(), Permission::kAgree);
    ASSERT_FALSE(imported.has_value());
    EXPECT_EQ(imported.error(), Error::kUnsupportedAlgorithm);
}

// ============================================================================
// Secret permissions, handler ownership and validation cache
// ============================================================================

class OpenSslKeyAgreementOwnershipTest : public OpenSslKeyAgreementTest
{
  protected:
    void SetUp() override
    {
        OpenSslKeyAgreementTest::SetUp();
        m_local = Generate(*m_factory);
        const auto remote = Generate(*m_factory);
        ASSERT_NE(m_local, nullptr);
        ASSERT_NE(remote, nullptr);
        const auto peer = m_factory->ExportKey(remote->GetHandle(), Format::kRaw);
        ASSERT_TRUE(peer.has_value());
        m_peer = peer.value().bytes;
    }

    static km::IKeyHandler::Sptr Generate(openssl::OpenSslKeyFactory& factory)
    {
        km::KeyGenerationRequest generate{};
        generate.algorithm = Row("ECDSA-P256");
        generate.permissions = Permission::kAgree;
        generate.public_key_permissions = Permission::kExport;
        auto key = factory.GenerateKey(generate);
        EXPECT_TRUE(key.has_value());
        return key.has_value() ? key.value() : nullptr;
    }

    km::IKeyHandler::Sptr m_local;
    Bytes m_peer;
};

TEST_F(OpenSslKeyAgreementOwnershipTest, SecretKeepsOnlyDeriveAndIsNeverExportable)
{
    auto request = MakeRequest(m_local, "ECDH-P256", m_peer);
    request.permissions = Permission::kAll;
    const auto agreement = m_factory->AgreeKey(request);
    ASSERT_TRUE(agreement.has_value());
    EXPECT_EQ(agreement.value()->GetHandle().permissions, Permission::kDerive);
    const auto exported = std::static_pointer_cast<openssl::OpenSslKeyHandler>(agreement.value())->Export();
    ASSERT_FALSE(exported.has_value());
    EXPECT_EQ(exported.error(), Error::kKeyNotExportable);

    request.permissions = Permission::kExport | Permission::kEncrypt;
    const auto restricted = m_factory->AgreeKey(request);
    ASSERT_TRUE(restricted.has_value());
    EXPECT_EQ(restricted.value()->GetHandle().permissions, Permission::kNone);
}

TEST_F(OpenSslKeyAgreementOwnershipTest, RejectsMissingForeignAndNonOwningHandlers)
{
    auto request = MakeRequest(m_local, "ECDH-P256", m_peer);
    request.private_key_handler = nullptr;
    auto result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    // A handler of this provider that owns another key.
    const auto other = Generate(*m_factory);
    ASSERT_NE(other, nullptr);
    request.private_key_handler = other.get();
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    // A handler issued by another provider.
    openssl::OpenSslKeyFactory foreign_factory{static_cast<common::ProviderId>(kProviderId + 1U)};
    const auto foreign = Generate(foreign_factory);
    ASSERT_NE(foreign, nullptr);
    request.private_key_handler = foreign.get();
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);

    // A released handler no longer owns the key its handle names.
    request.private_key_handler = m_local.get();
    ASSERT_TRUE(m_local->Release().has_value());
    result = m_factory->AgreeKey(request);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidArgument);
}

TEST_F(OpenSslKeyAgreementOwnershipTest, LocalKeyIsValidatedOnceAndReusedForLaterAgreements)
{
    const auto local = std::static_pointer_cast<openssl::OpenSslKeyHandler>(m_local);
    EXPECT_FALSE(local->IsAgreementKeyValidated());
    const auto first = m_factory->AgreeKey(MakeRequest(m_local, "ECDH-P256", m_peer));
    ASSERT_TRUE(first.has_value());
    EXPECT_TRUE(local->IsAgreementKeyValidated());
    const auto second = m_factory->AgreeKey(MakeRequest(m_local, "ECDH-P256", m_peer));
    ASSERT_TRUE(second.has_value());
    EXPECT_EQ(SecretBytes(first.value()), SecretBytes(second.value()));

    // The cache never skips the curve check of the request metadata.
    auto request = MakeRequest(m_local, "ECDH-P384", m_peer);
    request.private_key.algorithm = Row("ECDSA-P384");
    const auto mismatch = m_factory->AgreeKey(request);
    ASSERT_FALSE(mismatch.has_value());
    EXPECT_EQ(mismatch.error(), Error::kIncompatibleKeyType);
}

TEST_F(OpenSslKeyAgreementTest, FailedLocalKeyValidationIsNotCached)
{
    const auto spki = ReadP256SpkiDer();
    const auto local = Import("ECDSA-P256", spki, Permission::kAgree);
    ASSERT_TRUE(local.has_value());
    const auto& kat = kRfc5903Vectors[0];
    const auto peer = Uncompressed(FromHex(kat.grx), FromHex(kat.gry));
    auto request = MakeRequest(local.value(), "ECDH-P256", peer);
    request.private_key.permissions = Permission::kAgree;
    for (int attempt{0}; attempt < 2; ++attempt)
    {
        const auto result = m_factory->AgreeKey(request);
        ASSERT_FALSE(result.has_value());
        EXPECT_EQ(result.error(), Error::kKeyAgreementFailed);
    }
    EXPECT_FALSE(std::static_pointer_cast<openssl::OpenSslKeyHandler>(local.value())->IsAgreementKeyValidated());
}

TEST_F(OpenSslKeyAgreementTest, RawPointImportRejectsNullAndEmptyInput)
{
    const Bytes point{0x04U};
    km::KeyImportRequest import{};
    import.algorithm = Row("ECDSA-P256");
    import.format = Format::kRaw;
    import.permissions = Permission::kVerify;

    import.key_data = nullptr;
    import.key_data_size = point.size();
    auto result = openssl::ImportEcKey(kProviderId, import);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidFormat);

    import.key_data = point.data();
    import.key_data_size = 0U;
    result = openssl::ImportEcKey(kProviderId, import);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidFormat);
}
