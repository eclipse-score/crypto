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

/// @file score_api_key_binding_test.cpp
/// @brief Verifies the key-binding paths of context creation end to end.
///
/// Context creation binds and authorizes its key through
/// KeyManagementService::BindAndAuthorize, then initializes the handler with
/// the bound key. The success and permission-refusal paths are covered by
/// score_api_key_permissions_test. This file covers what happens after a key
/// has been loaded or bound, and how the provider is chosen for a key:
///
///   - a key slot whose material turns out incompatible with the requested
///     algorithm only once it is loaded is refused with kIncompatibleKeyType
///     (OpenSSL only, see the test);
///   - handler initialization failing after the key is bound;
///   - key-affinity provider selection, for a key slot referenced directly at
///     context creation and for a loaded key, when no provider is requested,
///     and the refusal when the requested provider type does not own the key.
///
/// Each failure is repeated more often than the PKCS#11 provider has sessions,
/// then followed by a valid context on the same connection, and on the same key
/// or slot wherever one can be valid. What that proves differs per provider and
/// is stated at each test: on PKCS#11 a failed context that was not rolled back
/// keeps a session, so the repeated refusals would exhaust the session pool; on
/// OpenSSL nothing bounded is consumed today, so the follow-up shows that the
/// failure is repeatable and the connection and slot stay usable.

#include "score/crypto/common/error_domain.hpp"
#include "score/crypto/config/key_management_context_config.hpp"
#include "score/crypto/config/key_operation_params.hpp"
#include "score/crypto/config/mac_context_config.hpp"
#include "score/crypto/contexts/i_key_management_context.hpp"
#include "score/crypto/contexts/i_mac_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/i_crypto_context.hpp"
#include "score/crypto/i_crypto_stack.hpp"
#include "score/crypto/types/common.hpp"

#ifdef SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED
#include "score/crypto/config/cipher_context_config.hpp"
#include "score/crypto/config/sign_context_config.hpp"
#include "score/crypto/contexts/i_cipher_context.hpp"
#include "score/crypto/contexts/i_sign_context.hpp"
#include "score/tests/utility/test_utility.hpp"

#include <cstdlib>
#endif

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace score::crypto;

namespace
{

#if !defined(SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED) && !defined(SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED)
static_assert(false, "At least one crypto backend must be enabled for the key binding tests");
#endif

// =========================================================================
// Constants
// =========================================================================

constexpr const char* kMacAlgorithm = "HMAC-SHA256";

/// A message that is not a test vector: the MAC cases compare two MACs over it
/// with each other, not with a known answer.
constexpr std::array<std::uint8_t, 11U> kMessage{'k', 'e', 'y', '-', 'b', 'i', 'n', 'd', 'i', 'n', 'g'};

/// How often each failure is repeated before the valid follow-up.
///
/// Above the PKCS#11 provider's default pool of 32 sessions
/// (Pkcs11Provider::QuerySessionLimits). A PKCS#11 MAC handler holds one
/// session until its context is removed, so a context that was not rolled back
/// would exhaust the pool: the refusal would change to kQuotaExceeded and the
/// valid context could not be created. The OpenSSL provider has no such bound
/// today (MAX_LOADED_KEYS_PER_CONNECTION is declared, not enforced), so there
/// the repetition only shows that the failure is repeatable.
constexpr std::size_t kRefusedAttempts = 40U;

#ifdef SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED
using tests::utility::read_bin;

/// Labelled AES-256 but holding a 16-byte key (see integration_test_config.json).
/// The label passes the check made before loading; the material fails the check
/// made after loading.
constexpr const char* kMislabelledAesSlot = "AES256_Labelled_AES128_Material_OpenSSL";
constexpr const char* kAes256CbcAlgorithm = "AES-256-CBC";

/// Deploys the same 16-byte key file as kMislabelledAesSlot, correctly labelled.
/// No algorithm fits the mislabelled slot, so this is as close to "the same
/// slot" as the valid follow-up can get.
constexpr const char* kAes128CbcSlot = "AES128_CBC_IntegrationTestKey_OpenSSL";
constexpr const char* kAes128CbcAlgorithm = "AES-128-CBC";

/// Holds the RFC 8032 test key, so a signature over the RFC message is known.
constexpr const char* kEd25519Slot = "Ed25519_RFC8032_IntegrationTestKey_OpenSSL";
constexpr const char* kEd25519Algorithm = "Ed25519";

std::string GetTestVectorPath()
{
    const char* directory = std::getenv("TEST_VECTORS_DIR");
    return std::string{directory != nullptr ? directory : "/opt/crypto/share/test_vectors"};
}
#endif

// =========================================================================
// Fixture
// =========================================================================

/// Owns the stack and one crypto context, so every context a test creates,
/// failed or not, goes over the same daemon connection.
class KeyBindingTest : public ::testing::Test
{
  protected:
    void SetUp() override
    {
        auto stack_result = CreateCryptoStack();
        ASSERT_TRUE(stack_result.has_value()) << "Failed to create crypto stack";
        m_stack = std::move(stack_result.value());

        auto ctx_result = m_stack->CreateCryptoContext();
        ASSERT_TRUE(ctx_result.has_value()) << "Failed to create crypto context";
        m_ctx = std::move(ctx_result.value());
    }

    /// Resolves a configured key slot by name. Callers ASSERT on the result.
    score::Result<CryptoResourceId> ResolveSlot(const char* slot_name)
    {
        return m_ctx->ResolveResource(slot_name, ResourceType::kKeySlot);
    }

    /// Creates a key management context on @p provider. Keys generated or loaded
    /// from it live as long as it does.
    std::unique_ptr<IKeyManagementContext> MakeKeyMgmtContext(ProviderType provider)
    {
        KeyManagementContextConfig config;
        config.SetProviderType(provider);
        auto result = m_ctx->CreateKeyManagementContext(config);
        EXPECT_TRUE(result.has_value()) << "Failed to create key management context";
        if (!result.has_value())
        {
            return nullptr;
        }
        return std::move(result.value());
    }

    /// Computes a single HMAC over kMessage.
    static std::vector<std::uint8_t> ComputeMac(IMacContext& mac)
    {
        std::vector<std::uint8_t> output(mac.GetMacSize(), 0U);
        EXPECT_TRUE(mac.Init().has_value()) << "MAC Init failed";
        EXPECT_TRUE(mac.Update({kMessage.data(), kMessage.size()}).has_value()) << "MAC Update failed";
        auto written = mac.Finalize({output.data(), output.size()});
        EXPECT_TRUE(written.has_value()) << "MAC Finalize failed";
        if (!written.has_value())
        {
            return {};
        }
        output.resize(written.value());
        return output;
    }

    std::unique_ptr<ICryptoStack> m_stack;
    std::unique_ptr<ICryptoContext> m_ctx;
};

/// Asserts that a context creation failed with @p expected, so a test cannot
/// pass on an unrelated failure such as an unresolved slot.
template <typename ContextResult>
void ExpectCreationFailure(const ContextResult& result, CryptoErrorCode expected, const char* what)
{
    ASSERT_FALSE(result.has_value()) << what << " succeeded, but was expected to fail";
    EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(expected))
        << what << " failed with '" << result.error().Message() << "'";
}

/// Runs @p create kRefusedAttempts times and expects each attempt to fail with
/// @p expected. Stops at the first unexpected result.
template <typename CreateFn>
void ExpectRepeatedCreationFailure(CreateFn create, CryptoErrorCode expected, const char* what)
{
    for (std::size_t attempt = 0U; (attempt < kRefusedAttempts) && !::testing::Test::HasFailure(); ++attempt)
    {
        SCOPED_TRACE(::testing::Message() << "attempt " << attempt);
        ExpectCreationFailure(create(), expected, what);
    }
}

// =========================================================================
// Key found incompatible only after loading
// =========================================================================

#ifdef SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED

/// Only the OpenSSL provider can reach this path. The check after loading
/// compares the length of an AES key with its label. The PKCS#11 provider
/// serves no AES operation; its one keyed operation, HMAC, takes a generic
/// secret of any length, so its keys are never refused after loading.
///
/// Two layers refuse this key with the same kIncompatibleKeyType: the check in
/// BindAndAuthorize after loading, and OpenSslCipherHandler::InitializeContext,
/// which also compares the key length with the algorithm. This end-to-end test
/// cannot tell them apart; the unit test
/// BindAndAuthorizeTest.IncompatibleLoadedSlotKeyIsRefusedAndReleasedAfterTheFailure
/// pins the check in BindAndAuthorize.
TEST_F(KeyBindingTest, SlotKeyIncompatibleAfterLoadingIsRefusedEveryTimeAndTheConnectionStaysUsable)
{
    const auto mislabelled_slot = ResolveSlot(kMislabelledAesSlot);
    ASSERT_TRUE(mislabelled_slot.has_value()) << "Failed to resolve key slot: " << kMislabelledAesSlot;
    const auto valid_slot = ResolveSlot(kAes128CbcSlot);
    ASSERT_TRUE(valid_slot.has_value()) << "Failed to resolve key slot: " << kAes128CbcSlot;

    // The slot is referenced directly, so it is not loaded yet when the key is
    // checked against the algorithm. Its label (AES-256) fits AES-256-CBC; the
    // 16 bytes it loads do not.
    CipherContextConfig refused_config;
    refused_config.SetAlgorithm(kAes256CbcAlgorithm)
        .SetKey(mislabelled_slot.value())
        .SetDirection(CipherDirection::kEncrypt)
        .SetProviderType(ProviderType::kSoftware);

    ExpectRepeatedCreationFailure(
        [this, &refused_config]() {
            return m_ctx->CreateCipherContext(refused_config);
        },
        CryptoErrorCode::kIncompatibleKeyType,
        "CreateCipherContext with a slot whose material is shorter than its label");
    ASSERT_FALSE(HasFailure());

    // The same key material, correctly labelled, on the same connection must
    // give working contexts: encrypt, then decrypt back.
    auto make_cipher = [this, &valid_slot](CipherDirection direction) {
        CipherContextConfig config;
        config.SetAlgorithm(kAes128CbcAlgorithm)
            .SetKey(valid_slot.value())
            .SetDirection(direction)
            .SetProviderType(ProviderType::kSoftware);
        return m_ctx->CreateCipherContext(config);
    };
    auto encrypt_ctx = make_cipher(CipherDirection::kEncrypt);
    ASSERT_TRUE(encrypt_ctx.has_value()) << "A valid encryption context after the refused ones must be created";
    auto decrypt_ctx = make_cipher(CipherDirection::kDecrypt);
    ASSERT_TRUE(decrypt_ctx.has_value()) << "A valid decryption context after the refused ones must be created";

    constexpr std::size_t kBlockSize = 16U;
    const std::vector<std::uint8_t> iv(kBlockSize, 0x11U);
    const std::vector<std::uint8_t> plaintext(2U * kBlockSize, 0xA5U);

    // Two full blocks plus one block of padding.
    std::vector<std::uint8_t> ciphertext(plaintext.size() + kBlockSize, 0U);
    auto encrypted = encrypt_ctx.value()->SingleShot(score::cpp::span<const std::uint8_t>{iv.data(), iv.size()},
                                                     {plaintext.data(), plaintext.size()},
                                                     {ciphertext.data(), ciphertext.size()});
    ASSERT_TRUE(encrypted.has_value()) << "Encryption on the valid context failed";
    ASSERT_EQ(encrypted.value(), plaintext.size() + kBlockSize);

    std::vector<std::uint8_t> recovered(ciphertext.size() + kBlockSize, 0U);
    auto decrypted = decrypt_ctx.value()->SingleShot(score::cpp::span<const std::uint8_t>{iv.data(), iv.size()},
                                                     {ciphertext.data(), ciphertext.size()},
                                                     {recovered.data(), recovered.size()});
    ASSERT_TRUE(decrypted.has_value()) << "Decryption on the valid context failed";
    recovered.resize(decrypted.value());
    EXPECT_EQ(recovered, plaintext);
}

// =========================================================================
// Handler initialization failing after the key is bound
// =========================================================================

/// OpenSSL: Ed25519 signs messages only. The key passes the binding checks, so
/// the prehashed mode is refused by the handler, after the key is bound.
/// OpenSSL slot keys are shared through the key registry, so this test cannot
/// see whether the refused contexts were rolled back; it shows that the refusal
/// is repeatable and that the slot still serves a working context afterwards.
TEST_F(KeyBindingTest, HandlerInitFailureAfterBindingLeavesTheSlotUsable_SoftwareProvider)
{
    const auto slot = ResolveSlot(kEd25519Slot);
    ASSERT_TRUE(slot.has_value()) << "Failed to resolve key slot: " << kEd25519Slot;

    SignContextConfig refused_config;
    refused_config.SetAlgorithm(kEd25519Algorithm)
        .SetKey(slot.value())
        .SetProviderType(ProviderType::kSoftware)
        .SetInputMode(SignatureInputMode::kPrehashed);
    ExpectRepeatedCreationFailure(
        [this, &refused_config]() {
            return m_ctx->CreateSignContext(refused_config);
        },
        CryptoErrorCode::kUnsupportedOperation,
        "CreateSignContext for prehashed Ed25519");
    ASSERT_FALSE(HasFailure());

    // The same slot in message mode must give a working context. Ed25519 is
    // deterministic, so the RFC 8032 signature also shows the right key is bound.
    SignContextConfig valid_config;
    valid_config.SetAlgorithm(kEd25519Algorithm).SetKey(slot.value()).SetProviderType(ProviderType::kSoftware);
    auto sign_ctx = m_ctx->CreateSignContext(valid_config);
    ASSERT_TRUE(sign_ctx.has_value()) << "A valid sign context on the same slot must be created after the refusals";

    const auto message = read_bin(GetTestVectorPath() + "/ed25519/RFC8032/message.bin");
    const auto expected = read_bin(GetTestVectorPath() + "/ed25519/RFC8032/signature.bin");
    ASSERT_FALSE(message.empty()) << "Missing RFC 8032 test vector";
    ASSERT_FALSE(expected.empty()) << "Missing RFC 8032 test vector";

    std::vector<std::uint8_t> signature(sign_ctx.value()->GetSignatureSize(), 0U);
    auto written = sign_ctx.value()->SingleShot({message.data(), message.size()}, {signature.data(), signature.size()});
    ASSERT_TRUE(written.has_value()) << "Signing on the valid context failed";
    signature.resize(written.value());
    EXPECT_EQ(signature, expected);
}

#endif  // SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED

#ifdef SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED

/// PKCS#11: a generated key is a session object that one handler at a time may
/// hold. A second context on a held key passes the binding checks, then fails
/// in the handler, which cannot acquire the key (kResourceBusy in the daemon,
/// reported as kOperationFailed).
///
/// This pins the current one-handler-per-key rule for session objects. If that
/// exclusivity is relaxed, this test must change. kOperationFailed also covers
/// other daemon errors, so the holder is created successfully on the same key
/// directly before the refusals, as the control case.
TEST_F(KeyBindingTest, HandlerInitFailureAfterBindingRollsBackTheContext_HardwareProvider)
{
    auto key_mgmt = MakeKeyMgmtContext(ProviderType::kHardware);
    ASSERT_NE(key_mgmt, nullptr);

    GenerateKeyParams params;
    params.SetAlgorithm(kMacAlgorithm).SetPermissions(KeyOperationPermission::kMac);
    auto key_result = key_mgmt->GenerateKey(params);
    ASSERT_TRUE(key_result.has_value()) << "GenerateKey failed";
    auto& key = key_result.value();

    MacContextConfig config;
    config.SetAlgorithm(kMacAlgorithm).SetKey(key).SetProviderType(ProviderType::kHardware);

    auto holder = m_ctx->CreateMacContext(config);
    ASSERT_TRUE(holder.has_value()) << "The first MAC context on the key must be created";

    // More refusals than the provider has sessions: each refused context must be
    // rolled back, or its handler keeps a session and the pool runs out.
    ExpectRepeatedCreationFailure(
        [this, &config]() {
            return m_ctx->CreateMacContext(config);
        },
        CryptoErrorCode::kOperationFailed,
        "CreateMacContext on a key another context holds");
    ASSERT_FALSE(HasFailure());

    // The refused attempts must not disturb the context that holds the key.
    const auto mac_by_holder = ComputeMac(*holder.value());
    ASSERT_FALSE(mac_by_holder.empty());

    // Once the holder is gone the key must be free. A rollback that released too
    // much would have destroyed the key, so this context could not be created.
    holder.value().reset();

    auto mac_ctx = m_ctx->CreateMacContext(config);
    ASSERT_TRUE(mac_ctx.has_value()) << "A valid MAC context on the same key must be created after the refusals";
    EXPECT_EQ(ComputeMac(*mac_ctx.value()), mac_by_holder) << "The valid context must use the same key";
}

#endif  // SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED

// =========================================================================
// Key-affinity provider selection
// =========================================================================

/// One provider's HMAC slot. Both slots of a build deploy the same key
/// material, so the MAC shows the right key is bound, not which provider
/// computed it; that the context can be created without a provider is what
/// shows affinity.
struct AffinityTestData
{
    const char* test_case_name;
    ProviderType provider;
    ProviderType other_provider;  ///< The provider type that does not own the slot.
    const char* mac_slot;
};

class KeyAffinityTest : public KeyBindingTest, public ::testing::WithParamInterface<AffinityTestData>
{
  protected:
    /// The MAC of kMessage from a context whose provider is requested
    /// explicitly, as the reference for the affinity cases.
    std::vector<std::uint8_t> ReferenceMac(const CryptoResourceId& slot)
    {
        MacContextConfig config;
        config.SetAlgorithm(kMacAlgorithm).SetKey(slot).SetProviderType(GetParam().provider);
        auto mac_ctx = m_ctx->CreateMacContext(config);
        EXPECT_TRUE(mac_ctx.has_value()) << "Reference MAC context with an explicit provider failed";
        if (!mac_ctx.has_value())
        {
            return {};
        }
        return ComputeMac(*mac_ctx.value());
    }

    /// A MAC context on @p key with no provider requested.
    auto MakeMacWithoutProvider(const CryptoResourceId& key)
    {
        MacContextConfig config;
        config.SetAlgorithm(kMacAlgorithm).SetKey(key);
        return m_ctx->CreateMacContext(config);
    }
};

/// With both providers built, the default provider is the PKCS#11 one, so the
/// SoftwareProvider case fails if affinity is not applied. The HardwareProvider
/// case, and both cases in a single-provider build, pass either way.
TEST_P(KeyAffinityTest, SlotReferencedDirectlySelectsTheProviderThatOwnsIt)
{
    const auto slot = ResolveSlot(GetParam().mac_slot);
    ASSERT_TRUE(slot.has_value()) << "Failed to resolve key slot: " << GetParam().mac_slot;
    const auto reference = ReferenceMac(slot.value());
    ASSERT_FALSE(reference.empty());

    auto mac_ctx = MakeMacWithoutProvider(slot.value());
    ASSERT_TRUE(mac_ctx.has_value()) << "A MAC context on a slot without a provider must be created";

    EXPECT_EQ(ComputeMac(*mac_ctx.value()), reference);
}

/// As above, for a key loaded through LoadKey.
TEST_P(KeyAffinityTest, LoadedKeySelectsTheProviderThatLoadedIt)
{
    const auto slot = ResolveSlot(GetParam().mac_slot);
    ASSERT_TRUE(slot.has_value()) << "Failed to resolve key slot: " << GetParam().mac_slot;
    const auto reference = ReferenceMac(slot.value());
    ASSERT_FALSE(reference.empty());

    auto key_mgmt = MakeKeyMgmtContext(GetParam().provider);
    ASSERT_NE(key_mgmt, nullptr);
    auto key_result = key_mgmt->LoadKey(slot.value());
    ASSERT_TRUE(key_result.has_value()) << "LoadKey failed for slot " << GetParam().mac_slot;
    auto& key = key_result.value();

    auto mac_ctx = MakeMacWithoutProvider(key);
    ASSERT_TRUE(mac_ctx.has_value()) << "A MAC context on a loaded key without a provider must be created";

    EXPECT_EQ(ComputeMac(*mac_ctx.value()), reference);
}

#if defined(SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED) && defined(SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED)

/// A slot requested on the provider type that does not own it is refused, for
/// either provider, and the same slot without a provider then works.
TEST_P(KeyAffinityTest, SlotOnAProviderTypeThatDoesNotOwnItIsRefused)
{
    const auto slot = ResolveSlot(GetParam().mac_slot);
    ASSERT_TRUE(slot.has_value()) << "Failed to resolve key slot: " << GetParam().mac_slot;

    MacContextConfig refused_config;
    refused_config.SetAlgorithm(kMacAlgorithm).SetKey(slot.value()).SetProviderType(GetParam().other_provider);
    ExpectRepeatedCreationFailure(
        [this, &refused_config]() {
            return m_ctx->CreateMacContext(refused_config);
        },
        CryptoErrorCode::kIncompatibleKeyType,
        "CreateMacContext on a slot with a provider type that does not own it");
    ASSERT_FALSE(HasFailure());

    auto mac_ctx = MakeMacWithoutProvider(slot.value());
    ASSERT_TRUE(mac_ctx.has_value()) << "The same slot without a provider must give a MAC context";
    EXPECT_FALSE(ComputeMac(*mac_ctx.value()).empty());
}

/// As above, for a key loaded through LoadKey.
TEST_P(KeyAffinityTest, LoadedKeyOnAProviderTypeThatDidNotLoadItIsRefused)
{
    const auto slot = ResolveSlot(GetParam().mac_slot);
    ASSERT_TRUE(slot.has_value()) << "Failed to resolve key slot: " << GetParam().mac_slot;

    auto key_mgmt = MakeKeyMgmtContext(GetParam().provider);
    ASSERT_NE(key_mgmt, nullptr);
    auto key_result = key_mgmt->LoadKey(slot.value());
    ASSERT_TRUE(key_result.has_value()) << "LoadKey failed for slot " << GetParam().mac_slot;
    auto& key = key_result.value();

    MacContextConfig refused_config;
    refused_config.SetAlgorithm(kMacAlgorithm).SetKey(key).SetProviderType(GetParam().other_provider);
    ExpectRepeatedCreationFailure(
        [this, &refused_config]() {
            return m_ctx->CreateMacContext(refused_config);
        },
        CryptoErrorCode::kIncompatibleKeyType,
        "CreateMacContext on a loaded key with a provider type that did not load it");
    ASSERT_FALSE(HasFailure());

    auto mac_ctx = MakeMacWithoutProvider(key);
    ASSERT_TRUE(mac_ctx.has_value()) << "The same key without a provider must give a MAC context";
    EXPECT_FALSE(ComputeMac(*mac_ctx.value()).empty());
}

#endif  // SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED && SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED

INSTANTIATE_TEST_SUITE_P(PerProvider,
                         KeyAffinityTest,
                         ::testing::Values(
#ifdef SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED
                             AffinityTestData{"SoftwareProvider",
                                              ProviderType::kSoftware,
                                              ProviderType::kHardware,
                                              "HMAC_SHA256_IntegrationTestKey_OpenSSL"}
#endif
#if defined(SCORE_CRYPTO_SOFTWARE_BACKEND_ENABLED) && defined(SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED)
                             ,
#endif
#ifdef SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED
                             AffinityTestData{"HardwareProvider",
                                              ProviderType::kHardware,
                                              ProviderType::kSoftware,
                                              "HMAC_SHA256_IntegrationTestKey"}
#endif
                             ),
                         [](const testing::TestParamInfo<KeyAffinityTest::ParamType>& info) {
                             return info.param.test_case_name;
                         });

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
