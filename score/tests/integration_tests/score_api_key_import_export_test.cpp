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

/// @file score_api_key_import_export_test.cpp
/// @brief End-to-end EC public-key import/export and daemon-owned ECDH shared-secret tests.

#include "score/crypto/config/key_management_context_config.hpp"
#include "score/crypto/config/key_operation_params.hpp"
#include "score/crypto/contexts/i_key_management_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/i_crypto_context.hpp"
#include "score/crypto/i_crypto_stack.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/key.hpp"
#include "score/result/result.h"
#include "score/tests/utility/test_utility.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace score::crypto;
using tests::utility::read_bin;

namespace
{

std::string GetTestVectorPath(const std::string_view relative_path)
{
    const char* dir = std::getenv("TEST_VECTORS_DIR");
    return std::string{dir != nullptr ? dir : "/opt/crypto/share/test_vectors"} + std::string{relative_path};
}

enum class EcCurve
{
    kP256,
    kP384
};

enum class PublicKeyFormat
{
    kRaw,
    kDer
};

/// Reads a public-key test vector.
/// For kRaw, constructs SEC 1 uncompressed encoding: 0x04 || X || Y.
/// For kDer, returns the complete SubjectPublicKeyInfo DER bytes.
std::vector<std::uint8_t> ReadPublicKey(const EcCurve curve, const PublicKeyFormat format)
{
    std::string curve_directory;
    std::string file_prefix;
    std::size_t coordinate_size{0U};

    switch (curve)
    {
        case EcCurve::kP256:
            curve_directory = "/ecdsa/P256/";
            file_prefix = "p256";
            coordinate_size = 32U;
            break;
        case EcCurve::kP384:
            curve_directory = "/ecdsa/P384/";
            file_prefix = "p384";
            coordinate_size = 48U;
            break;
        default:
            ADD_FAILURE() << "Unsupported EC curve";
            return {};
    }

    if (format == PublicKeyFormat::kDer)
    {
        return read_bin(GetTestVectorPath(curve_directory + file_prefix + "_public_key.der"));
    }

    const auto x = read_bin(GetTestVectorPath(curve_directory + file_prefix + "_ux.bin"));
    const auto y = read_bin(GetTestVectorPath(curve_directory + file_prefix + "_uy.bin"));

    if ((x.size() != coordinate_size) || (y.size() != coordinate_size))
    {
        ADD_FAILURE() << "Unexpected EC coordinate size. Expected " << coordinate_size << " bytes, got X=" << x.size()
                      << " and Y=" << y.size();
        return {};
    }

    std::vector<std::uint8_t> public_key;
    public_key.reserve(1U + x.size() + y.size());
    public_key.push_back(0x04U);
    public_key.insert(public_key.end(), x.begin(), x.end());
    public_key.insert(public_key.end(), y.begin(), y.end());
    return public_key;
}

class KeyImportExportTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        auto stack_result = CreateCryptoStack();
        ASSERT_TRUE(stack_result.has_value()) << "Failed to create crypto stack";
        stack_ = std::move(stack_result.value());

        auto ctx_result = stack_->CreateCryptoContext();
        ASSERT_TRUE(ctx_result.has_value()) << "Failed to create crypto context";
        ctx_ = std::move(ctx_result.value());

        KeyManagementContextConfig key_mgmt_config;
        key_mgmt_config.SetProviderType(ProviderType::kSoftware);
        auto key_mgmt_result = ctx_->CreateKeyManagementContext(key_mgmt_config);
        ASSERT_TRUE(key_mgmt_result.has_value()) << "Failed to create key management context";
        key_mgmt_ = std::move(key_mgmt_result.value());
    }

    ICryptoStack::Uptr stack_;
    ICryptoContext::Uptr ctx_;
    std::unique_ptr<IKeyManagementContext> key_mgmt_;
};

TEST_F(KeyImportExportTest, ImportThenExport_P384_ReproducesInputPoint)
{
    const auto point = ReadPublicKey(EcCurve::kP384, PublicKeyFormat::kRaw);
    ASSERT_EQ(point.size(), 97U);

    ImportKeyParams import_params;
    import_params.SetKeyData(point.data(), point.size())
        .SetFormat(FormatType::kRaw)
        .SetAlgorithm("ECDSA-P384-SHA512")
        .SetPermissions(KeyOperationPermission::kVerify | KeyOperationPermission::kExport);

    auto key_result = key_mgmt_->ImportKey(import_params);
    ASSERT_TRUE(key_result.has_value());
    auto key = std::move(key_result.value());
    ASSERT_TRUE(key.IsActive());

    auto size_result = key_mgmt_->GetExportKeySize(key, FormatType::kRaw);
    ASSERT_TRUE(size_result.has_value());
    EXPECT_EQ(size_result.value(), point.size());

    std::vector<std::uint8_t> exported(size_result.value(), 0U);
    auto written = key_mgmt_->ExportKey(key, {exported.data(), exported.size()}, FormatType::kRaw);
    ASSERT_TRUE(written.has_value());
    ASSERT_EQ(written.value(), point.size());
    EXPECT_EQ(exported, point);
}

TEST_F(KeyImportExportTest, ImportThenExport_P256_ReproducesInputPoint)
{
    const auto point = ReadPublicKey(EcCurve::kP256, PublicKeyFormat::kRaw);
    ASSERT_EQ(point.size(), 65U);

    ImportKeyParams import_params;
    import_params.SetKeyData(point.data(), point.size())
        .SetFormat(FormatType::kRaw)
        .SetAlgorithm("ECDSA-P256-SHA256")
        .SetPermissions(KeyOperationPermission::kVerify | KeyOperationPermission::kExport);

    auto key_result = key_mgmt_->ImportKey(import_params);
    ASSERT_TRUE(key_result.has_value());
    auto key = std::move(key_result.value());

    auto size_result = key_mgmt_->GetExportKeySize(key, FormatType::kRaw);
    ASSERT_TRUE(size_result.has_value());
    EXPECT_EQ(size_result.value(), point.size());

    std::vector<std::uint8_t> exported(size_result.value(), 0U);
    auto written = key_mgmt_->ExportKey(key, {exported.data(), exported.size()}, FormatType::kRaw);
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), point.size());
    EXPECT_EQ(exported, point);
}

struct RoundTripCurve
{
    std::string algorithm;
    std::size_t point_size;
};

class KeyImportExportRoundTripTest : public KeyImportExportTest, public ::testing::WithParamInterface<RoundTripCurve>
{
};

TEST_P(KeyImportExportRoundTripTest, GenerateExportImportReExport)
{
    const auto& curve = GetParam();

    GenerateKeyParams gen_params;
    gen_params.SetAlgorithm(curve.algorithm)
        .SetPermissions(KeyOperationPermission::kSign)
        .SetPublicKeyPermissions(KeyOperationPermission::kVerify | KeyOperationPermission::kExport);

    auto generated = key_mgmt_->GenerateKey(gen_params);
    ASSERT_TRUE(generated.has_value()) << "Generation failed for " << curve.algorithm;
    auto gen_key = std::move(generated.value());

    auto gen_size = key_mgmt_->GetExportKeySize(gen_key, FormatType::kRaw);
    ASSERT_TRUE(gen_size.has_value());
    ASSERT_EQ(gen_size.value(), curve.point_size);

    std::vector<std::uint8_t> exported(gen_size.value(), 0U);
    auto written = key_mgmt_->ExportKey(gen_key, {exported.data(), exported.size()}, FormatType::kRaw);
    ASSERT_TRUE(written.has_value());
    ASSERT_EQ(written.value(), curve.point_size);
    EXPECT_EQ(exported.front(), 0x04U);

    ImportKeyParams import_params;
    import_params.SetKeyData(exported.data(), exported.size())
        .SetFormat(FormatType::kRaw)
        .SetAlgorithm(curve.algorithm)
        .SetPermissions(KeyOperationPermission::kVerify | KeyOperationPermission::kExport);

    auto reimported = key_mgmt_->ImportKey(import_params);
    ASSERT_TRUE(reimported.has_value());
    auto reimported_key = std::move(reimported.value());

    std::vector<std::uint8_t> reexported(curve.point_size, 0U);
    auto rewritten = key_mgmt_->ExportKey(reimported_key, {reexported.data(), reexported.size()}, FormatType::kRaw);
    ASSERT_TRUE(rewritten.has_value());
    ASSERT_EQ(rewritten.value(), curve.point_size);
    EXPECT_EQ(reexported, exported);
}

INSTANTIATE_TEST_SUITE_P(AllThreePrimeCurves,
                         KeyImportExportRoundTripTest,
                         ::testing::Values(RoundTripCurve{"ECDSA-P256-SHA256", 65U},
                                           RoundTripCurve{"ECDSA-P384-SHA512", 97U},
                                           RoundTripCurve{"ECDSA-P521-SHA512", 133U}),
                         [](const ::testing::TestParamInfo<RoundTripCurve>& info) {
                             return std::to_string(info.param.point_size) + "BytesPoint";
                         });

TEST_F(KeyImportExportTest, ExportWithoutPermission_IsRejected)
{
    const auto point = ReadPublicKey(EcCurve::kP256, PublicKeyFormat::kRaw);

    ImportKeyParams import_params;
    import_params.SetKeyData(point.data(), point.size())
        .SetFormat(FormatType::kRaw)
        .SetAlgorithm("ECDSA-P256-SHA256")
        .SetPermissions(KeyOperationPermission::kVerify);

    auto key_result = key_mgmt_->ImportKey(import_params);
    ASSERT_TRUE(key_result.has_value());
    auto key = std::move(key_result.value());

    EXPECT_FALSE(key_mgmt_->GetExportKeySize(key, FormatType::kRaw).has_value());

    std::vector<std::uint8_t> buffer(point.size(), 0U);
    EXPECT_FALSE(key_mgmt_->ExportKey(key, {buffer.data(), buffer.size()}, FormatType::kRaw).has_value());
}

struct AgreementCurve
{
    std::string key_algorithm;
    std::string agreement_algorithm;
    std::size_t public_size;
};

class KeyAgreementTest : public KeyImportExportTest, public ::testing::WithParamInterface<AgreementCurve>
{
};

TEST_P(KeyAgreementTest, ExchangePublicKeysAndRetainOnlyEphemeralSecretHandles)
{
    const auto& curve = GetParam();
    GenerateKeyParams generate;
    generate.SetAlgorithm(curve.key_algorithm)
        .SetPermissions(KeyOperationPermission::kAgree)
        .SetPublicKeyPermissions(KeyOperationPermission::kExport);
    auto alice_result = key_mgmt_->GenerateKey(generate);
    auto bob_result = key_mgmt_->GenerateKey(generate);
    ASSERT_TRUE(alice_result.has_value());
    ASSERT_TRUE(bob_result.has_value());
    auto alice = std::move(alice_result.value());
    auto bob = std::move(bob_result.value());

    auto alice_size = key_mgmt_->GetExportKeySize(alice, FormatType::kRaw);
    auto bob_size = key_mgmt_->GetExportKeySize(bob, FormatType::kRaw);
    ASSERT_TRUE(alice_size.has_value());
    ASSERT_TRUE(bob_size.has_value());
    ASSERT_EQ(alice_size.value(), curve.public_size);
    ASSERT_EQ(bob_size.value(), curve.public_size);
    std::vector<std::uint8_t> alice_public(curve.public_size, 0U);
    std::vector<std::uint8_t> bob_public(curve.public_size, 0U);
    const auto alice_export = key_mgmt_->ExportKey(alice, {alice_public.data(), alice_public.size()}, FormatType::kRaw);
    const auto bob_export = key_mgmt_->ExportKey(bob, {bob_public.data(), bob_public.size()}, FormatType::kRaw);
    ASSERT_TRUE(alice_export.has_value());
    ASSERT_TRUE(bob_export.has_value());
    ASSERT_EQ(alice_export.value(), curve.public_size);
    ASSERT_EQ(bob_export.value(), curve.public_size);

    AgreeKeyParams alice_agree;
    alice_agree.SetPrivateKey(alice)
        .SetPeerPublicKey({bob_public.data(), bob_public.size()})
        .SetAgreementAlgorithm(curve.agreement_algorithm)
        .SetPermissions(KeyOperationPermission::kDerive);
    // Leave Alice's format unset to exercise the raw default through IPC.
    AgreeKeyParams bob_agree;
    bob_agree.SetPrivateKey(bob)
        .SetPeerPublicKey({alice_public.data(), alice_public.size()})
        .SetAgreementAlgorithm(curve.agreement_algorithm)
        .SetPublicKeyFormat(FormatType::kRaw)
        .SetPermissions(KeyOperationPermission::kAll);
    auto alice_secret_result = key_mgmt_->AgreeKey(alice_agree);
    auto bob_secret_result = key_mgmt_->AgreeKey(bob_agree);
    ASSERT_TRUE(alice_secret_result.has_value());
    ASSERT_TRUE(bob_secret_result.has_value());
    auto alice_secret = std::move(alice_secret_result.value());
    auto bob_secret = std::move(bob_secret_result.value());
    ASSERT_TRUE(alice_secret.IsActive());
    ASSERT_TRUE(bob_secret.IsActive());
    EXPECT_NE(alice_secret.Id().id, 0U);
    EXPECT_NE(alice_secret.Id().id, bob_secret.Id().id);
    EXPECT_NE(alice_secret.Id().id, alice.Id().id);
    EXPECT_EQ(alice_secret.Id().type, ResourceType::kKey);
    EXPECT_EQ(alice_secret.Id().persistence, ResourcePersistence::kEphemeral);
    EXPECT_EQ(alice_secret.Id().primary_provider, alice.Id().primary_provider);
    EXPECT_EQ(bob_secret.Id().primary_provider, bob.Id().primary_provider);

    // Raw agreement material remains daemon-owned, even with kAll requested.
    // Equality of the actual bytes is checked by provider tests, not by exporting to clients.
    EXPECT_FALSE(key_mgmt_->GetExportKeySize(alice_secret, FormatType::kRaw).has_value());
    EXPECT_FALSE(key_mgmt_->GetExportKeySize(bob_secret, FormatType::kRaw).has_value());
    const std::vector<std::uint8_t> untouched(66U, 0xA5U);
    auto output = untouched;
    EXPECT_FALSE(key_mgmt_->ExportKey(bob_secret, {output.data(), output.size()}, FormatType::kRaw).has_value());
    EXPECT_EQ(output, untouched);

    ASSERT_TRUE(alice.Release().has_value());
    ASSERT_TRUE(bob.Release().has_value());
    EXPECT_TRUE(alice_secret.IsActive());
    EXPECT_TRUE(bob_secret.IsActive());
    ASSERT_TRUE(alice_secret.Release().has_value());
    EXPECT_FALSE(alice_secret.IsActive());
    ASSERT_TRUE(bob_secret.Release().has_value());
    EXPECT_FALSE(bob_secret.IsActive());
}

TEST_P(KeyAgreementTest, RejectsInvalidPeerMissingAgreePermissionAndDerivedOutput)
{
    const auto& curve = GetParam();
    GenerateKeyParams generate;
    generate.SetAlgorithm(curve.key_algorithm)
        .SetPermissions(KeyOperationPermission::kSign)
        .SetPublicKeyPermissions(KeyOperationPermission::kExport);
    auto denied_result = key_mgmt_->GenerateKey(generate);
    ASSERT_TRUE(denied_result.has_value());
    auto denied = std::move(denied_result.value());
    std::vector<std::uint8_t> peer(curve.public_size, 0U);
    const auto exported = key_mgmt_->ExportKey(denied, {peer.data(), peer.size()}, FormatType::kRaw);
    ASSERT_TRUE(exported.has_value());
    ASSERT_EQ(exported.value(), curve.public_size);
    AgreeKeyParams agree;
    agree.SetPrivateKey(denied)
        .SetPeerPublicKey({peer.data(), peer.size()})
        .SetAgreementAlgorithm(curve.agreement_algorithm)
        .SetPermissions(KeyOperationPermission::kDerive);
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());

    generate.SetPermissions(KeyOperationPermission::kAgree);
    auto local_result = key_mgmt_->GenerateKey(generate);
    ASSERT_TRUE(local_result.has_value());
    auto local = std::move(local_result.value());
    agree.SetPrivateKey(local);
    agree.SetDerivedKeyAlgorithm("AES-256");
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());
    agree.derived_key_algorithm.reset();
    agree.SetKdf(KdfParameters{});
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());
    agree.kdf.reset();
    agree.SetPeerPublicKey({peer.data(), peer.size() - 1U});
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());
    agree.SetPeerPublicKey({peer.data(), peer.size()}).SetPublicKeyFormat(FormatType::kPem);
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());
    agree.SetPublicKeyFormat(FormatType::kRaw);
    // Signature rows, key rows and unknown names are not agreement mechanisms.
    for (const auto* name : {"ECDH-P999", "ECDSA-P256-SHA256", "ECDSA-P384", "SHARED-SECRET"})
    {
        agree.SetAgreementAlgorithm(name);
        EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value()) << name;
    }
    agree.SetAgreementAlgorithm(curve.agreement_algorithm);
    const auto released_id = local.Id();
    ASSERT_TRUE(local.Release().has_value());
    agree.SetPrivateKey(released_id);
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());
}

TEST_P(KeyAgreementTest, AcceptsCompressedRawPeerPublicKey)
{
    const auto& curve = GetParam();
    GenerateKeyParams generate;
    generate.SetAlgorithm(curve.key_algorithm)
        .SetPermissions(KeyOperationPermission::kAgree)
        .SetPublicKeyPermissions(KeyOperationPermission::kExport);
    auto local_result = key_mgmt_->GenerateKey(generate);
    auto peer_result = key_mgmt_->GenerateKey(generate);
    ASSERT_TRUE(local_result.has_value());
    ASSERT_TRUE(peer_result.has_value());
    auto local = std::move(local_result.value());
    auto peer_key = std::move(peer_result.value());

    std::vector<std::uint8_t> uncompressed(curve.public_size, 0U);
    const auto exported = key_mgmt_->ExportKey(peer_key, {uncompressed.data(), uncompressed.size()}, FormatType::kRaw);
    ASSERT_TRUE(exported.has_value());
    ASSERT_EQ(exported.value(), curve.public_size);

    // 0x02/0x03 || X, where the tag carries the parity of Y.
    const std::size_t field_size = (curve.public_size - 1U) / 2U;
    std::vector<std::uint8_t> compressed(uncompressed.begin(),
                                         uncompressed.begin() + static_cast<std::ptrdiff_t>(1U + field_size));
    compressed[0] = static_cast<std::uint8_t>(0x02U | (uncompressed.back() & 0x01U));

    AgreeKeyParams agree;
    agree.SetPrivateKey(local)
        .SetPeerPublicKey({compressed.data(), compressed.size()})
        .SetAgreementAlgorithm(curve.agreement_algorithm)
        .SetPublicKeyFormat(FormatType::kRaw)
        .SetPermissions(KeyOperationPermission::kDerive);
    auto secret = key_mgmt_->AgreeKey(agree);
    ASSERT_TRUE(secret.has_value());
    EXPECT_TRUE(secret.value().IsActive());

    // A compressed X outside the field is rejected.
    std::fill(compressed.begin() + 1, compressed.end(), 0xFFU);
    agree.SetPeerPublicKey({compressed.data(), compressed.size()});
    EXPECT_FALSE(key_mgmt_->AgreeKey(agree).has_value());

    ASSERT_TRUE(secret.value().Release().has_value());
    ASSERT_TRUE(local.Release().has_value());
    ASSERT_TRUE(peer_key.Release().has_value());
}

INSTANTIATE_TEST_SUITE_P(AllThreePrimeCurves,
                         KeyAgreementTest,
                         ::testing::Values(AgreementCurve{"ECDSA-P256", "ECDH-P256", 65U},
                                           AgreementCurve{"ECDSA-P384", "ECDH-P384", 97U},
                                           AgreementCurve{"ECDSA-P521", "ECDH-P521", 133U}));

TEST_F(KeyImportExportTest, ImportMalformedRawPoint_IsRejected)
{
    auto point = ReadPublicKey(EcCurve::kP384, PublicKeyFormat::kRaw);
    // 50 bytes: neither compressed (49) nor uncompressed (97) P-384 length.
    point.resize(50U);
    point[0] = 0x03U;

    ImportKeyParams import_params;
    import_params.SetKeyData(point.data(), point.size())
        .SetFormat(FormatType::kRaw)
        .SetAlgorithm("ECDSA-P384-SHA512")
        .SetPermissions(KeyOperationPermission::kVerify);

    EXPECT_FALSE(key_mgmt_->ImportKey(import_params).has_value());
}

TEST_F(KeyImportExportTest, ImportEmptyKeyData_IsRejected)
{
    ImportKeyParams import_params;
    import_params.SetFormat(FormatType::kRaw)
        .SetAlgorithm("ECDSA-P256-SHA256")
        .SetPermissions(KeyOperationPermission::kVerify);

    EXPECT_FALSE(key_mgmt_->ImportKey(import_params).has_value());
}

TEST_F(KeyImportExportTest, ImportDerP384WithMatchingAlgorithm_Succeeds)
{
    const auto der_key = ReadPublicKey(EcCurve::kP384, PublicKeyFormat::kDer);

    ASSERT_FALSE(der_key.empty());
    ASSERT_EQ(der_key.size(), 120U);

    ImportKeyParams import_params;
    import_params.SetKeyData(der_key.data(), der_key.size())
        .SetFormat(FormatType::kDer)
        .SetAlgorithm("ECDSA-P384-SHA512")
        .SetPermissions(KeyOperationPermission::kVerify | KeyOperationPermission::kExport);

    auto key_result = key_mgmt_->ImportKey(import_params);
    ASSERT_TRUE(key_result.has_value()) << "Importing a valid P-384 SubjectPublicKeyInfo DER key must succeed";

    auto key = std::move(key_result.value());
    EXPECT_TRUE(key.IsActive());
}

TEST_F(KeyImportExportTest, ImportDerP384WithP256Algorithm_IsRejected)
{
    const auto der_key = ReadPublicKey(EcCurve::kP384, PublicKeyFormat::kDer);

    ASSERT_FALSE(der_key.empty());
    ASSERT_EQ(der_key.size(), 120U);

    ImportKeyParams import_params;
    import_params.SetKeyData(der_key.data(), der_key.size())
        .SetFormat(FormatType::kDer)
        .SetAlgorithm("ECDSA-P256-SHA256")
        .SetPermissions(KeyOperationPermission::kVerify | KeyOperationPermission::kExport);

    const auto result = key_mgmt_->ImportKey(import_params);
    EXPECT_FALSE(result.has_value());
}

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
