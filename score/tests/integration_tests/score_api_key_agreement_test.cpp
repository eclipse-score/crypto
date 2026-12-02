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

/// @file score_api_key_agreement_test.cpp
/// @brief End-to-end ECDH and daemon-owned ephemeral shared-secret handle tests.

#include "score/crypto/config/key_management_context_config.hpp"
#include "score/crypto/config/key_operation_params.hpp"
#include "score/crypto/contexts/i_key_management_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/i_crypto_context.hpp"
#include "score/crypto/i_crypto_stack.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/key.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace score::crypto;

namespace
{

struct AgreementCurve
{
    std::string key_algorithm;
    std::string agreement_algorithm;
    std::size_t public_size;
};

class KeyAgreementTest : public ::testing::TestWithParam<AgreementCurve>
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

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
