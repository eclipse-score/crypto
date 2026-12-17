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

/// @file test_provider_aead.cpp
/// @brief AES-GCM through the OpenSSL provider and its handler factory.
///
/// Known-answer vectors are the NIST CAVP records under score/tests/test_vectors/aead.

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_handler.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"
#include "score/crypto/src/daemon/provider/handler/i_crypto_handler_factory.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/aead_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/i_provider.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/operations/aead/openssl_aead_handler.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/provider_openssl.hpp"
#include "score/crypto/src/daemon/provider/score_provider/operations/aead/aead_executor.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/key.hpp"

namespace common = score::crypto::daemon::common;
namespace key_management = score::crypto::daemon::key_management;
namespace provider = score::crypto::daemon::provider;
namespace aead_ops = score::crypto::daemon::provider::handler::aead_handler_operations;

namespace
{

using Bytes = std::vector<std::uint8_t>;
using ConstSpan = score::cpp::span<const std::uint8_t>;
using MutableSpan = score::cpp::span<std::uint8_t>;
using score::crypto::CipherDirection;
using Permission = score::crypto::KeyOperationPermission;

constexpr std::size_t kTagSize = 16U;
constexpr std::uint8_t kCallerFill = 0xEEU;

ConstSpan In(const Bytes& bytes)
{
    return ConstSpan{bytes.data(), bytes.size()};
}

MutableSpan Out(Bytes& bytes)
{
    return MutableSpan{bytes.data(), bytes.size()};
}

/// Catalog row of @p name.
/// The daemon resolves names before a provider sees them.
score::crypto::AlgorithmDescriptor Row(std::string_view name)
{
    const auto row = score::crypto::GetAlgorithmDescriptor(name);
    EXPECT_TRUE(row.has_value()) << "not in the catalog: " << name;
    return row.value_or(score::crypto::AlgorithmDescriptor{});
}

struct GcmCase
{
    std::string name;
    std::string algorithm;
    std::string key_algorithm;
    Bytes key;
    Bytes iv;
    Bytes aad;
    Bytes plaintext;
    Bytes ciphertext;
    Bytes tag;
};

void PrintTo(const GcmCase& test_case, std::ostream* os)
{
    *os << test_case.name;
}

// NIST CAVP records under score/tests/test_vectors/aead.
// Each directory's reference.md lists its records.
constexpr std::size_t kCavpAcceptedPerKeySize = 6U;
constexpr std::size_t kCavpRejectedPerKeySize = 2U;
constexpr std::size_t kCavpKeySizes = 3U;

/// Contents of @p path, or nullopt when it cannot be opened.
/// An empty file is an empty field.
std::optional<Bytes> ReadVectorFile(const std::string& path)
{
    std::ifstream file(path, std::ios::binary);
    if (!file.is_open())
    {
        return std::nullopt;
    }
    return Bytes((std::istreambuf_iterator<char>(file)), std::istreambuf_iterator<char>());
}

/// Records whose files are missing are left out.
/// NistCavpVectorsAreDeployed counts them.
std::vector<GcmCase> CavpCases(const std::string& record_prefix, std::size_t count, bool accepted)
{
    std::vector<GcmCase> cases;
    for (const char* bits : {"128", "192", "256"})
    {
        for (std::size_t i = 1U; i <= count; ++i)
        {
            const std::string record = record_prefix + std::to_string(i);
            const std::string base = std::string{"score/tests/test_vectors/aead/GCM-AES"} + bits + "/" + record + "_";
            const auto key = ReadVectorFile(base + "key.bin");
            const auto iv = ReadVectorFile(base + "iv.bin");
            const auto aad = ReadVectorFile(base + "aad.bin");
            const auto ciphertext = ReadVectorFile(base + "ciphertext.bin");
            const auto tag = ReadVectorFile(base + "tag.bin");
            const auto plaintext = accepted ? ReadVectorFile(base + "plaintext.bin") : std::optional<Bytes>{Bytes{}};
            if (!key || !iv || !aad || !ciphertext || !tag || !plaintext)
            {
                continue;
            }
            cases.push_back({std::string{"AES"} + bits + "_" + record,
                             std::string{"AES-"} + bits + "-GCM",
                             std::string{"AES-"} + bits,
                             *key,
                             *iv,
                             *aad,
                             *plaintext,
                             *ciphertext,
                             *tag});
        }
    }
    return cases;
}

std::vector<GcmCase> CavpAcceptedCases()
{
    return CavpCases("vector", kCavpAcceptedPerKeySize, true);
}

/// Records CAVP marks FAIL: their tag does not authenticate, so they carry no plaintext.
std::vector<GcmCase> CavpRejectedCases()
{
    return CavpCases("fail", kCavpRejectedPerKeySize, false);
}

/// The accepted record vector4 of each key size, whose payload and AAD both span several blocks.
std::vector<GcmCase> CavpTamperCases()
{
    std::vector<GcmCase> cases = CavpAcceptedCases();
    cases.erase(std::remove_if(cases.begin(),
                               cases.end(),
                               [](const GcmCase& test_case) {
                                   return test_case.name.find("_vector4") == std::string::npos;
                               }),
                cases.end());
    return cases;
}

/// The accepted record @p name, such as AES128_vector3.
GcmCase CavpCase(const std::string& name)
{
    for (const auto& test_case : CavpAcceptedCases())
    {
        if (test_case.name == name)
        {
            return test_case;
        }
    }
    ADD_FAILURE() << "CAVP record " << name << " is not deployed";
    return GcmCase{};
}

class ProviderAeadTestBase : public ::testing::Test
{
  protected:
    /// The provider is initialized once per process.
    /// Both suites share it.
    static void SetUpTestSuite()
    {
        if (provider_ == nullptr)
        {
            provider_ = std::make_shared<provider::score_provider::openssl::OpenSSL>();
            ASSERT_TRUE(provider_->Initialize(provider::ProviderInitContext{0, "OPENSSL"}));
            key_factory_ = provider_->GetKeyFactory();
        }
        ASSERT_NE(key_factory_, nullptr);
    }

  public:
    static void ShutdownProvider()
    {
        key_factory_.reset();
        if (provider_ != nullptr)
        {
            provider_->Shutdown();
            provider_.reset();
        }
    }

  protected:
    static key_management::IKeyHandler::Sptr ImportKey(const std::string& key_algorithm, const Bytes& key)
    {
        key_management::KeyImportRequest request;
        request.key_data = key.data();
        request.key_data_size = key.size();
        request.algorithm = Row(key_algorithm);
        request.format = score::crypto::FormatType::kRaw;
        request.permissions = Permission::kEncrypt | Permission::kDecrypt;
        auto result = key_factory_->ImportKey(request);
        EXPECT_TRUE(result.has_value()) << key_algorithm;
        return result.has_value() ? result.value() : nullptr;
    }

    static key_management::IKeyHandler::Sptr GenerateKey(const std::string& key_algorithm)
    {
        key_management::KeyGenerationRequest request;
        request.algorithm = Row(key_algorithm);
        request.permissions = Permission::kEncrypt | Permission::kDecrypt;
        auto result = key_factory_->GenerateKey(request);
        EXPECT_TRUE(result.has_value()) << key_algorithm;
        return result.has_value() ? result.value() : nullptr;
    }

    static score::Result<common::Handler::Sptr> TryCreateHandler(const std::string& type, const std::string& algorithm)
    {
        auto factory = provider_->GetCryptoHandlerFactory();
        EXPECT_NE(factory, nullptr);
        return factory->CreateHandler(type, Row(algorithm));
    }

    static common::Handler::Sptr CreateHandler(const std::string& algorithm)
    {
        auto result = TryCreateHandler("AEAD", algorithm);
        EXPECT_TRUE(result.has_value()) << algorithm;
        return result.has_value() ? result.value() : nullptr;
    }

    static common::InitializationParams InitParams(const key_management::IKeyHandler& key, CipherDirection direction)
    {
        common::InitializationParams params;
        params.provider_id = provider_->GetProviderId();
        params.context_node_id = 1U;
        params.key_node_id = 1U;
        params.bound_key_handler = &key;
        params.context_creation_params.resize(common::kContextModeParamIndex + 1U);
        params.context_creation_params[common::kContextModeParamIndex] =
            static_cast<std::uint8_t>(common::ToContextMode(direction));
        return params;
    }

    /// An AEAD handler for @p algorithm bound to @p key in @p direction.
    static common::Handler::Sptr BoundHandler(const std::string& algorithm,
                                              const key_management::IKeyHandler& key,
                                              CipherDirection direction)
    {
        auto handler = CreateHandler(algorithm);
        if (handler == nullptr)
        {
            return nullptr;
        }
        const auto initialized = handler->InitializeContext(InitParams(key, direction));
        EXPECT_TRUE(initialized.has_value()) << algorithm;
        return initialized.has_value() ? handler : nullptr;
    }

    static score::crypto::Expected<common::ResponseParameters, common::DaemonErrorCode>
    TryRun(common::Handler& handler, common::OperationAction action, common::RequestParameters request = {})
    {
        return handler.Execute({common::actors::OP_ACTOR_AEAD_HANDLER, action}, request);
    }

    static common::ResponseParameters Run(common::Handler& handler,
                                          common::OperationAction action,
                                          common::RequestParameters request = {})
    {
        auto result = TryRun(handler, action, std::move(request));
        EXPECT_TRUE(result.has_value()) << "action " << action;
        return result.has_value() ? result.value() : common::ResponseParameters{};
    }

    /// Streams @p input through UPDATE in chunks of @p chunk_sizes, the last chunk taking the remainder.
    static Bytes UpdateInChunks(common::Handler& handler,
                                const Bytes& input,
                                const std::vector<std::size_t>& chunk_sizes)
    {
        Bytes output(input.size(), kCallerFill);
        std::size_t consumed = 0U;
        std::size_t produced = 0U;
        std::size_t index = 0U;
        while (consumed < input.size())
        {
            const std::size_t remaining = input.size() - consumed;
            const std::size_t chunk =
                (index < chunk_sizes.size()) ? std::min(chunk_sizes[index], remaining) : remaining;
            ++index;
            const ConstSpan in{input.data() + consumed, chunk};
            const MutableSpan out{output.data() + produced, output.size() - produced};
            auto response = Run(handler, aead_ops::AEAD_UPDATE, {in, out});
            if (response.empty())
            {
                return {};
            }
            produced += static_cast<std::size_t>(std::get<std::uint64_t>(response.at(0)));
            consumed += chunk;
        }
        output.resize(produced);
        return output;
    }

    static std::shared_ptr<provider::IProvider> provider_;
    static std::shared_ptr<key_management::IKeyFactory> key_factory_;
};

std::shared_ptr<provider::IProvider> ProviderAeadTestBase::provider_;
std::shared_ptr<key_management::IKeyFactory> ProviderAeadTestBase::key_factory_;

class ProviderAeadKatTest : public ProviderAeadTestBase, public ::testing::WithParamInterface<GcmCase>
{
  protected:
    void SetUp() override
    {
        key_ = ImportKey(GetParam().key_algorithm, GetParam().key);
        ASSERT_NE(key_, nullptr);
    }

    common::Handler::Sptr Encryptor()
    {
        return BoundHandler(GetParam().algorithm, *key_, CipherDirection::kEncrypt);
    }

    common::Handler::Sptr Decryptor()
    {
        return BoundHandler(GetParam().algorithm, *key_, CipherDirection::kDecrypt);
    }

    /// Runs a whole decryption stream and returns the tag verdict.
    /// @p plaintext receives the output.
    bool DecryptStream(common::Handler& handler,
                       const Bytes& aad,
                       const Bytes& ciphertext,
                       const Bytes& tag,
                       Bytes& plaintext)
    {
        const auto& test_case = GetParam();
        EXPECT_TRUE(TryRun(handler, aead_ops::AEAD_INIT, {In(test_case.iv)}).has_value());
        EXPECT_TRUE(TryRun(handler, aead_ops::AEAD_UPDATE_AAD, {In(aad)}).has_value());
        plaintext = UpdateInChunks(handler, ciphertext, {});
        auto verified = Run(handler, aead_ops::AEAD_VERIFY_FINALIZE, {In(tag)});
        return !verified.empty() && std::get<bool>(verified.at(0));
    }

    key_management::IKeyHandler::Sptr key_;
};

TEST_P(ProviderAeadKatTest, StreamingEncryptMatchesKnownAnswer)
{
    const auto& test_case = GetParam();
    auto handler = Encryptor();
    ASSERT_NE(handler, nullptr);

    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_INIT, {In(test_case.iv)}).empty());
    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_UPDATE_AAD, {In(test_case.aad)}).empty());
    const Bytes ciphertext = UpdateInChunks(*handler, test_case.plaintext, {});
    Bytes tag(kTagSize, kCallerFill);
    auto finalized = Run(*handler, aead_ops::AEAD_FINALIZE, {Out(tag)});

    ASSERT_EQ(finalized.size(), 1U);
    EXPECT_EQ(std::get<std::uint64_t>(finalized.at(0)), kTagSize);
    EXPECT_EQ(ciphertext, test_case.ciphertext);
    EXPECT_EQ(tag, test_case.tag);
}

TEST_P(ProviderAeadKatTest, SingleShotEncryptMatchesKnownAnswer)
{
    const auto& test_case = GetParam();
    auto handler = Encryptor();
    ASSERT_NE(handler, nullptr);
    Bytes ciphertext(test_case.plaintext.size(), kCallerFill);
    Bytes tag(kTagSize, kCallerFill);

    auto response = Run(*handler,
                        aead_ops::AEAD_ENCRYPT_SS,
                        {In(test_case.iv), In(test_case.aad), In(test_case.plaintext), Out(ciphertext), Out(tag)});

    ASSERT_EQ(response.size(), 2U);
    EXPECT_EQ(std::get<std::uint64_t>(response.at(0)), test_case.ciphertext.size());
    EXPECT_EQ(std::get<std::uint64_t>(response.at(1)), kTagSize);
    EXPECT_EQ(ciphertext, test_case.ciphertext);
    EXPECT_EQ(tag, test_case.tag);
}

TEST_P(ProviderAeadKatTest, StreamingDecryptMatchesKnownAnswerAndVerifiesTag)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes plaintext;

    EXPECT_TRUE(DecryptStream(*handler, test_case.aad, test_case.ciphertext, test_case.tag, plaintext));
    EXPECT_EQ(plaintext, test_case.plaintext);
}

TEST_P(ProviderAeadKatTest, SingleShotDecryptMatchesKnownAnswerAndVerifiesTag)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes plaintext(test_case.ciphertext.size(), kCallerFill);

    auto response =
        Run(*handler,
            aead_ops::AEAD_DECRYPT_SS,
            {In(test_case.iv), In(test_case.aad), In(test_case.ciphertext), In(test_case.tag), Out(plaintext)});

    ASSERT_EQ(response.size(), 2U);
    EXPECT_EQ(std::get<std::uint64_t>(response.at(0)), test_case.plaintext.size());
    EXPECT_TRUE(std::get<bool>(response.at(1)));
    EXPECT_EQ(plaintext, test_case.plaintext);
}

/// Chunk boundaries off the AES block grid and AAD split over several calls give the same answer.
TEST_P(ProviderAeadKatTest, UnevenChunksAndSplitAadMatchKnownAnswer)
{
    const auto& test_case = GetParam();
    auto handler = Encryptor();
    ASSERT_NE(handler, nullptr);

    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_INIT, {In(test_case.iv)}).empty());
    const std::size_t aad_split_a = std::min<std::size_t>(3U, test_case.aad.size());
    const std::size_t aad_split_b = std::min<std::size_t>(17U, test_case.aad.size());
    for (const auto& [begin, end] : {std::pair<std::size_t, std::size_t>{0U, aad_split_a},
                                     std::pair<std::size_t, std::size_t>{aad_split_a, aad_split_b},
                                     std::pair<std::size_t, std::size_t>{aad_split_b, test_case.aad.size()}})
    {
        const ConstSpan piece{test_case.aad.data() + begin, end - begin};
        ASSERT_TRUE(Run(*handler, aead_ops::AEAD_UPDATE_AAD, {piece}).empty());
    }
    const Bytes ciphertext = UpdateInChunks(*handler, test_case.plaintext, {1U, 7U, 13U, 0U, 21U});
    Bytes tag(kTagSize, kCallerFill);
    ASSERT_FALSE(Run(*handler, aead_ops::AEAD_FINALIZE, {Out(tag)}).empty());

    EXPECT_EQ(ciphertext, test_case.ciphertext);
    EXPECT_EQ(tag, test_case.tag);
}

/// Tamper and reuse checks do not depend on the record, so one record per key size runs them.
class ProviderAeadTamperTest : public ProviderAeadKatTest
{
};

// A tag mismatch returns false, not an error.
TEST_P(ProviderAeadTamperTest, FlippedTagBitFailsVerification)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes tag = test_case.tag;
    tag.back() ^= 0x01U;
    Bytes plaintext;

    EXPECT_FALSE(DecryptStream(*handler, test_case.aad, test_case.ciphertext, tag, plaintext));
}

TEST_P(ProviderAeadTamperTest, TamperedCiphertextFailsVerification)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes ciphertext = test_case.ciphertext;
    ciphertext.front() ^= 0x80U;
    Bytes plaintext;

    EXPECT_FALSE(DecryptStream(*handler, test_case.aad, ciphertext, test_case.tag, plaintext));
}

TEST_P(ProviderAeadTamperTest, TamperedOrMissingAadFailsVerification)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes aad = test_case.aad;
    aad.back() ^= 0x01U;
    Bytes plaintext;

    EXPECT_FALSE(DecryptStream(*handler, aad, test_case.ciphertext, test_case.tag, plaintext));
    EXPECT_FALSE(DecryptStream(*handler, Bytes{}, test_case.ciphertext, test_case.tag, plaintext));
}

// On a mismatch DECRYPT_SS returns [0, false] and the output is wiped.
TEST_P(ProviderAeadTamperTest, SingleShotDecryptWithBadTagReturnsFalseAndWipesOutput)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes tag = test_case.tag;
    tag.front() ^= 0x01U;
    Bytes plaintext(test_case.ciphertext.size(), kCallerFill);

    auto response = Run(*handler,
                        aead_ops::AEAD_DECRYPT_SS,
                        {In(test_case.iv), In(test_case.aad), In(test_case.ciphertext), In(tag), Out(plaintext)});

    ASSERT_EQ(response.size(), 2U);
    EXPECT_EQ(std::get<std::uint64_t>(response.at(0)), 0U);
    EXPECT_FALSE(std::get<bool>(response.at(1)));
    EXPECT_EQ(plaintext, Bytes(test_case.ciphertext.size(), 0x00U)) << "unauthenticated plaintext must not survive";
}

TEST_P(ProviderAeadTamperTest, SingleShotDecryptOfTamperedCiphertextWipesOutput)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes ciphertext = test_case.ciphertext;
    ciphertext.back() ^= 0x01U;
    Bytes plaintext(ciphertext.size(), kCallerFill);

    auto response = Run(*handler,
                        aead_ops::AEAD_DECRYPT_SS,
                        {In(test_case.iv), In(test_case.aad), In(ciphertext), In(test_case.tag), Out(plaintext)});

    ASSERT_EQ(response.size(), 2U);
    EXPECT_FALSE(std::get<bool>(response.at(1)));
    EXPECT_EQ(plaintext, Bytes(ciphertext.size(), 0x00U));
}

// A finalize ends the stream whatever its outcome, so a mismatch is followed by a fresh Init on the same context.
TEST_P(ProviderAeadTamperTest, ContextDecryptsCorrectlyAfterAMismatch)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes bad_tag = test_case.tag;
    bad_tag.back() ^= 0x01U;
    Bytes plaintext;
    ASSERT_FALSE(DecryptStream(*handler, test_case.aad, test_case.ciphertext, bad_tag, plaintext));

    EXPECT_TRUE(DecryptStream(*handler, test_case.aad, test_case.ciphertext, test_case.tag, plaintext));
    EXPECT_EQ(plaintext, test_case.plaintext);
}

INSTANTIATE_TEST_SUITE_P(NistCavp,
                         ProviderAeadTamperTest,
                         ::testing::ValuesIn(CavpTamperCases()),
                         [](const ::testing::TestParamInfo<GcmCase>& info) {
                             return info.param.name;
                         });

INSTANTIATE_TEST_SUITE_P(NistCavp,
                         ProviderAeadKatTest,
                         ::testing::ValuesIn(CavpAcceptedCases()),
                         [](const ::testing::TestParamInfo<GcmCase>& info) {
                             return info.param.name;
                         });

class ProviderAeadCavpRejectTest : public ProviderAeadKatTest
{
};

TEST_P(ProviderAeadCavpRejectTest, StreamingDecryptReportsMismatch)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes plaintext;

    EXPECT_FALSE(DecryptStream(*handler, test_case.aad, test_case.ciphertext, test_case.tag, plaintext));
}

TEST_P(ProviderAeadCavpRejectTest, SingleShotDecryptReportsMismatchAndWipesOutput)
{
    const auto& test_case = GetParam();
    auto handler = Decryptor();
    ASSERT_NE(handler, nullptr);
    Bytes plaintext(test_case.ciphertext.size(), kCallerFill);

    auto response =
        Run(*handler,
            aead_ops::AEAD_DECRYPT_SS,
            {In(test_case.iv), In(test_case.aad), In(test_case.ciphertext), In(test_case.tag), Out(plaintext)});

    ASSERT_EQ(response.size(), 2U);
    EXPECT_EQ(std::get<std::uint64_t>(response.at(0)), 0U);
    EXPECT_FALSE(std::get<bool>(response.at(1)));
    EXPECT_EQ(plaintext, Bytes(test_case.ciphertext.size(), 0x00U));
}

INSTANTIATE_TEST_SUITE_P(NistCavp,
                         ProviderAeadCavpRejectTest,
                         ::testing::ValuesIn(CavpRejectedCases()),
                         [](const ::testing::TestParamInfo<GcmCase>& info) {
                             return info.param.name;
                         });

// The CAVP suites skip a record whose files are missing, so a lost data dependency shows up here.
TEST(ProviderAeadCavpVectors, NistCavpVectorsAreDeployed)
{
    EXPECT_EQ(CavpAcceptedCases().size(), kCavpAcceptedPerKeySize * kCavpKeySizes);
    EXPECT_EQ(CavpRejectedCases().size(), kCavpRejectedPerKeySize * kCavpKeySizes);
}

class ProviderAeadTest : public ProviderAeadTestBase
{
};

TEST_F(ProviderAeadTest, GeneratedKeysRoundTripForEveryGcmRow)
{
    const Bytes nonce(12U, 0x42U);
    const Bytes aad{0x01U, 0x02U, 0x03U};
    Bytes message(100U);
    for (std::size_t i = 0U; i < message.size(); ++i)
    {
        message[i] = static_cast<std::uint8_t>(i);
    }

    for (const auto& [algorithm, key_algorithm] : {std::pair<std::string, std::string>{"AES-128-GCM", "AES-128"},
                                                   std::pair<std::string, std::string>{"AES-192-GCM", "AES-192"},
                                                   std::pair<std::string, std::string>{"AES-256-GCM", "AES-256"}})
    {
        SCOPED_TRACE(algorithm);
        auto key = GenerateKey(key_algorithm);
        ASSERT_NE(key, nullptr);
        auto encryptor = BoundHandler(algorithm, *key, CipherDirection::kEncrypt);
        auto decryptor = BoundHandler(algorithm, *key, CipherDirection::kDecrypt);
        ASSERT_NE(encryptor, nullptr);
        ASSERT_NE(decryptor, nullptr);

        Bytes ciphertext(message.size(), kCallerFill);
        Bytes tag(kTagSize, kCallerFill);
        ASSERT_FALSE(
            Run(*encryptor, aead_ops::AEAD_ENCRYPT_SS, {In(nonce), In(aad), In(message), Out(ciphertext), Out(tag)})
                .empty());
        EXPECT_NE(ciphertext, message);

        ASSERT_TRUE(Run(*decryptor, aead_ops::AEAD_INIT, {In(nonce)}).empty());
        ASSERT_TRUE(Run(*decryptor, aead_ops::AEAD_UPDATE_AAD, {In(aad)}).empty());
        const Bytes recovered = UpdateInChunks(*decryptor, ciphertext, {33U, 33U});
        auto verified = Run(*decryptor, aead_ops::AEAD_VERIFY_FINALIZE, {In(tag)});
        ASSERT_EQ(verified.size(), 1U);
        EXPECT_TRUE(std::get<bool>(verified.at(0)));
        EXPECT_EQ(recovered, message);
    }
}

/// The key length must match the algorithm, or OpenSSL would over-read a short key.
TEST_F(ProviderAeadTest, SixteenByteKeyIsRefusedForAes256Gcm)
{
    auto key = ImportKey("AES-128", Bytes(16U, 0x00U));
    ASSERT_NE(key, nullptr);
    auto handler = CreateHandler("AES-256-GCM");
    ASSERT_NE(handler, nullptr);

    const auto initialized = handler->InitializeContext(InitParams(*key, CipherDirection::kEncrypt));

    ASSERT_FALSE(initialized.has_value());
    EXPECT_EQ(initialized.error(), common::DaemonErrorCode::kIncompatibleKeyType);
}

TEST_F(ProviderAeadTest, MissingKeyIsRefused)
{
    auto handler = CreateHandler("AES-128-GCM");
    ASSERT_NE(handler, nullptr);
    common::InitializationParams params;
    params.provider_id = provider_->GetProviderId();
    params.context_creation_params.resize(common::kContextModeParamIndex + 1U);
    params.context_creation_params[common::kContextModeParamIndex] =
        static_cast<std::uint8_t>(common::ContextMode::kEncrypt);

    const auto initialized = handler->InitializeContext(params);

    ASSERT_FALSE(initialized.has_value());
    EXPECT_EQ(initialized.error(), common::DaemonErrorCode::kInvalidArgument);
}

/// A context created for another provider must not use this provider's key handler.
TEST_F(ProviderAeadTest, KeyBoundUnderAnotherProviderIdIsRefused)
{
    auto key = ImportKey("AES-128", Bytes(16U, 0x00U));
    ASSERT_NE(key, nullptr);
    auto handler = CreateHandler("AES-128-GCM");
    ASSERT_NE(handler, nullptr);
    auto params = InitParams(*key, CipherDirection::kEncrypt);
    params.provider_id = static_cast<common::ProviderId>(provider_->GetProviderId() + 1U);

    const auto initialized = handler->InitializeContext(params);

    ASSERT_FALSE(initialized.has_value());
    EXPECT_EQ(initialized.error(), common::DaemonErrorCode::kInvalidArgument);
}

/// Reset discards a half-done stream.
/// The next message on the same context matches its known answer.
TEST_F(ProviderAeadTest, ResetThenReuseMatchesKnownAnswer)
{
    const GcmCase record = CavpCase("AES128_vector3");
    auto key = ImportKey(record.key_algorithm, record.key);
    ASSERT_NE(key, nullptr);
    auto handler = BoundHandler(record.algorithm, *key, CipherDirection::kEncrypt);
    ASSERT_NE(handler, nullptr);

    const Bytes other_nonce(12U, 0x99U);
    const Bytes junk(40U, 0x77U);
    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_INIT, {In(other_nonce)}).empty());
    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_UPDATE_AAD, {In(junk)}).empty());
    ASSERT_FALSE(UpdateInChunks(*handler, junk, {}).empty());
    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_RESET).empty());

    const auto after_reset = TryRun(*handler, aead_ops::AEAD_UPDATE, {In(junk), MutableSpan{}});
    ASSERT_FALSE(after_reset.has_value());
    EXPECT_EQ(after_reset.error(), common::DaemonErrorCode::kInvalidStreamOperation);

    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_INIT, {In(record.iv)}).empty());
    ASSERT_TRUE(Run(*handler, aead_ops::AEAD_UPDATE_AAD, {In(record.aad)}).empty());
    const Bytes ciphertext = UpdateInChunks(*handler, record.plaintext, {});
    Bytes tag(kTagSize, kCallerFill);
    ASSERT_FALSE(Run(*handler, aead_ops::AEAD_FINALIZE, {Out(tag)}).empty());

    EXPECT_EQ(ciphertext, record.ciphertext);
    EXPECT_EQ(tag, record.tag);
}

// Single-shot is valid only in its direction and refused while a stream is open.
TEST_F(ProviderAeadTest, SingleShotRefusedInWrongDirectionAndDuringStream)
{
    auto key = GenerateKey("AES-256");
    ASSERT_NE(key, nullptr);
    auto decryptor = BoundHandler("AES-256-GCM", *key, CipherDirection::kDecrypt);
    auto encryptor = BoundHandler("AES-256-GCM", *key, CipherDirection::kEncrypt);
    ASSERT_NE(decryptor, nullptr);
    ASSERT_NE(encryptor, nullptr);
    const Bytes nonce(12U, 0x01U);
    const Bytes message(8U, 0x02U);
    Bytes output(message.size(), kCallerFill);
    Bytes tag(kTagSize, kCallerFill);

    const auto wrong_direction =
        TryRun(*decryptor, aead_ops::AEAD_ENCRYPT_SS, {In(nonce), ConstSpan{}, In(message), Out(output), Out(tag)});
    ASSERT_FALSE(wrong_direction.has_value());
    EXPECT_EQ(wrong_direction.error(), common::DaemonErrorCode::kInvalidOperation);

    ASSERT_TRUE(Run(*encryptor, aead_ops::AEAD_INIT, {In(nonce)}).empty());
    const auto during_stream =
        TryRun(*encryptor, aead_ops::AEAD_ENCRYPT_SS, {In(nonce), ConstSpan{}, In(message), Out(output), Out(tag)});
    ASSERT_FALSE(during_stream.has_value());
    EXPECT_EQ(during_stream.error(), common::DaemonErrorCode::kOperationInProgress);
}

/// An empty payload travels with an empty in-band output placeholder in both single-shot directions.
TEST_F(ProviderAeadTest, EmptyPayloadSingleShotWithInBandPlaceholderMatchesKnownAnswer)
{
    const GcmCase record = CavpCase("AES256_vector6");
    auto key = ImportKey(record.key_algorithm, record.key);
    ASSERT_NE(key, nullptr);
    auto encryptor = BoundHandler(record.algorithm, *key, CipherDirection::kEncrypt);
    auto decryptor = BoundHandler(record.algorithm, *key, CipherDirection::kDecrypt);
    ASSERT_NE(encryptor, nullptr);
    ASSERT_NE(decryptor, nullptr);
    Bytes tag(kTagSize, kCallerFill);

    auto encrypted =
        Run(*encryptor, aead_ops::AEAD_ENCRYPT_SS, {In(record.iv), ConstSpan{}, ConstSpan{}, ConstSpan{}, Out(tag)});
    ASSERT_EQ(encrypted.size(), 2U);
    EXPECT_EQ(std::get<std::uint64_t>(encrypted.at(0)), 0U);
    EXPECT_EQ(tag, record.tag);

    auto decrypted = Run(
        *decryptor, aead_ops::AEAD_DECRYPT_SS, {In(record.iv), ConstSpan{}, ConstSpan{}, In(record.tag), ConstSpan{}});
    ASSERT_EQ(decrypted.size(), 2U);
    EXPECT_TRUE(std::get<bool>(decrypted.at(1)));
}

TEST_F(ProviderAeadTest, FactoryServesEveryGcmRowAsAead)
{
    for (const auto* algorithm : {"AES-128-GCM", "AES-192-GCM", "AES-256-GCM"})
    {
        EXPECT_TRUE(TryCreateHandler("AEAD", algorithm).has_value()) << algorithm;
    }
}

TEST_F(ProviderAeadTest, FactoryRefusesCbcRowAsAead)
{
    const auto result = TryCreateHandler("AEAD", "AES-256-CBC");

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(*result.error(),
              static_cast<score::result::ErrorCode>(score::crypto::CryptoErrorCode::kUnsupportedAlgorithm));
}

/// GCM through the unauthenticated cipher path would drop the tag, so the CIPHER factory refuses it.
TEST_F(ProviderAeadTest, FactoryRefusesGcmRowAsCipher)
{
    const auto result = TryCreateHandler("CIPHER", "AES-256-GCM");

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(*result.error(),
              static_cast<score::result::ErrorCode>(score::crypto::CryptoErrorCode::kUnsupportedAlgorithm));
}

// ---------------------------------------------------------------------------
// OpenSslAeadHandler typed operations, called without the executor's checks
// ---------------------------------------------------------------------------

using OpenSslAeadHandler = provider::score_provider::openssl::handler::OpenSslAeadHandler;

std::unique_ptr<OpenSslAeadHandler> MakeOpenSslAeadHandler(std::string_view algorithm)
{
    return std::make_unique<OpenSslAeadHandler>(
        std::make_unique<provider::score_provider::operations::aead::AeadExecutor>(), Row(algorithm));
}

/// OpenSSL reads exactly its IV length from the nonce, so the handler itself refuses any other length.
TEST_F(ProviderAeadTest, HandlerInitRefusesNonceOtherThanCipherIvLength)
{
    auto key = ImportKey("AES-128", Bytes(16U, 0x00U));
    ASSERT_NE(key, nullptr);
    auto handler = MakeOpenSslAeadHandler("AES-128-GCM");
    ASSERT_TRUE(handler->InitializeContext(InitParams(*key, CipherDirection::kEncrypt)).has_value());

    for (const std::size_t length : {11U, 13U})
    {
        const Bytes nonce(length, 0x01U);
        const auto result = handler->InitAead(In(nonce));
        ASSERT_FALSE(result.has_value()) << length;
        EXPECT_EQ(result.error(), common::DaemonErrorCode::kInvalidArgument) << length;
    }
    const Bytes nonce(12U, 0x01U);
    EXPECT_TRUE(handler->InitAead(In(nonce)).has_value());
}

/// The provider's single-shot overrides, called without the executor, match the known answer of an AES-128 record both
/// ways.
TEST_F(ProviderAeadTest, HandlerSingleShotRoundTripMatchesKnownAnswer)
{
    const GcmCase record = CavpCase("AES128_vector3");
    auto key = ImportKey(record.key_algorithm, record.key);
    ASSERT_NE(key, nullptr);
    auto encryptor = MakeOpenSslAeadHandler(record.algorithm);
    auto decryptor = MakeOpenSslAeadHandler(record.algorithm);
    ASSERT_TRUE(encryptor->InitializeContext(InitParams(*key, CipherDirection::kEncrypt)).has_value());
    ASSERT_TRUE(decryptor->InitializeContext(InitParams(*key, CipherDirection::kDecrypt)).has_value());
    Bytes ciphertext(record.plaintext.size(), kCallerFill);
    Bytes tag(kTagSize, kCallerFill);

    const auto written = encryptor->EncryptSingleShotAead(
        In(record.iv), In(record.aad), In(record.plaintext), Out(ciphertext), Out(tag));

    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(written.value(), record.ciphertext.size());
    EXPECT_EQ(ciphertext, record.ciphertext);
    EXPECT_EQ(tag, record.tag);

    Bytes plaintext(record.ciphertext.size(), kCallerFill);
    const auto authentic = decryptor->DecryptSingleShotAead(
        In(record.iv), In(record.aad), In(record.ciphertext), In(record.tag), Out(plaintext));

    ASSERT_TRUE(authentic.has_value());
    EXPECT_TRUE(authentic.value());
    EXPECT_EQ(plaintext, record.plaintext);
}

/// A mismatch is a false verdict, not an error, and the same handler then decrypts the genuine message.
TEST_F(ProviderAeadTest, HandlerSingleShotDecryptWithBadTagReturnsFalse)
{
    const GcmCase record = CavpCase("AES128_vector3");
    auto key = ImportKey(record.key_algorithm, record.key);
    ASSERT_NE(key, nullptr);
    auto decryptor = MakeOpenSslAeadHandler(record.algorithm);
    ASSERT_TRUE(decryptor->InitializeContext(InitParams(*key, CipherDirection::kDecrypt)).has_value());
    Bytes bad_tag = record.tag;
    bad_tag.back() ^= 0x01U;
    Bytes plaintext(record.ciphertext.size(), kCallerFill);

    const auto rejected = decryptor->DecryptSingleShotAead(
        In(record.iv), In(record.aad), In(record.ciphertext), In(bad_tag), Out(plaintext));

    ASSERT_TRUE(rejected.has_value());
    EXPECT_FALSE(rejected.value());

    const auto accepted = decryptor->DecryptSingleShotAead(
        In(record.iv), In(record.aad), In(record.ciphertext), In(record.tag), Out(plaintext));
    ASSERT_TRUE(accepted.has_value());
    EXPECT_TRUE(accepted.value());
    EXPECT_EQ(plaintext, record.plaintext);
}

TEST_F(ProviderAeadTest, HandlerSingleShotBeforeInitializeContextReportsStreamNotInitialized)
{
    auto handler = MakeOpenSslAeadHandler("AES-128-GCM");
    const Bytes nonce(12U, 0x01U);
    const Bytes input(16U, 0x02U);
    const Bytes tag_in(kTagSize, 0x03U);
    Bytes output(16U, kCallerFill);
    Bytes tag(kTagSize, kCallerFill);

    const auto encrypted = handler->EncryptSingleShotAead(In(nonce), ConstSpan{}, In(input), Out(output), Out(tag));
    const auto decrypted = handler->DecryptSingleShotAead(In(nonce), ConstSpan{}, In(input), In(tag_in), Out(output));

    ASSERT_FALSE(encrypted.has_value());
    EXPECT_EQ(encrypted.error(), common::DaemonErrorCode::kStreamNotInitialized);
    ASSERT_FALSE(decrypted.has_value());
    EXPECT_EQ(decrypted.error(), common::DaemonErrorCode::kStreamNotInitialized);
    EXPECT_EQ(output, Bytes(16U, kCallerFill));
    EXPECT_EQ(tag, Bytes(kTagSize, kCallerFill));
}

/// Before InitializeContext() there is no EVP context, so every typed operation reports an uninitialized stream.
TEST_F(ProviderAeadTest, HandlerOperationsBeforeInitializeContextReportStreamNotInitialized)
{
    auto handler = MakeOpenSslAeadHandler("AES-128-GCM");
    const Bytes nonce(12U, 0x01U);
    const Bytes input(16U, 0x02U);
    Bytes output(16U, kCallerFill);
    Bytes tag(kTagSize, kCallerFill);

    const auto init = handler->InitAead(In(nonce));
    const auto aad = handler->UpdateAad(In(input));
    const auto update = handler->UpdateAead(In(input), Out(output));
    const auto finalize = handler->FinalizeAead(Out(tag));
    const auto verify = handler->VerifyAndFinalizeAead(In(tag));

    ASSERT_FALSE(init.has_value());
    EXPECT_EQ(init.error(), common::DaemonErrorCode::kStreamNotInitialized);
    ASSERT_FALSE(aad.has_value());
    EXPECT_EQ(aad.error(), common::DaemonErrorCode::kStreamNotInitialized);
    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), common::DaemonErrorCode::kStreamNotInitialized);
    ASSERT_FALSE(finalize.has_value());
    EXPECT_EQ(finalize.error(), common::DaemonErrorCode::kStreamNotInitialized);
    ASSERT_FALSE(verify.has_value());
    EXPECT_EQ(verify.error(), common::DaemonErrorCode::kStreamNotInitialized);
    EXPECT_EQ(output, Bytes(16U, kCallerFill));
    EXPECT_EQ(tag, Bytes(kTagSize, kCallerFill));
}

/// The handler checks its own buffer sizes, so OpenSSL never writes past a short output or reads a wrong-length tag.
TEST_F(ProviderAeadTest, HandlerStreamOperationsRefuseWrongBufferSizes)
{
    auto key = ImportKey("AES-128", Bytes(16U, 0x00U));
    ASSERT_NE(key, nullptr);
    auto encryptor = MakeOpenSslAeadHandler("AES-128-GCM");
    auto decryptor = MakeOpenSslAeadHandler("AES-128-GCM");
    ASSERT_TRUE(encryptor->InitializeContext(InitParams(*key, CipherDirection::kEncrypt)).has_value());
    ASSERT_TRUE(decryptor->InitializeContext(InitParams(*key, CipherDirection::kDecrypt)).has_value());
    const Bytes nonce(12U, 0x01U);
    ASSERT_TRUE(encryptor->InitAead(In(nonce)).has_value());
    ASSERT_TRUE(decryptor->InitAead(In(nonce)).has_value());
    const Bytes input(16U, 0x02U);
    Bytes short_output(15U, kCallerFill);
    Bytes short_tag(kTagSize - 1U, kCallerFill);

    const auto update = encryptor->UpdateAead(In(input), Out(short_output));
    const auto finalize = encryptor->FinalizeAead(Out(short_tag));

    ASSERT_FALSE(update.has_value());
    EXPECT_EQ(update.error(), common::DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_EQ(short_output, Bytes(15U, kCallerFill));
    ASSERT_FALSE(finalize.has_value());
    EXPECT_EQ(finalize.error(), common::DaemonErrorCode::kInsufficientBufferSize);
    EXPECT_EQ(short_tag, Bytes(kTagSize - 1U, kCallerFill));

    for (const std::size_t length : {kTagSize - 1U, kTagSize + 1U})
    {
        const Bytes tag_in(length, 0x03U);
        const auto verify = decryptor->VerifyAndFinalizeAead(In(tag_in));
        ASSERT_FALSE(verify.has_value()) << length;
        EXPECT_EQ(verify.error(), common::DaemonErrorCode::kInvalidArgument) << length;
    }
}

/// A failed re-initialisation drops the earlier key, so the handler cannot keep encrypting under it.
TEST_F(ProviderAeadTest, HandlerReinitialisedWithWrongKeyLengthRefusesInitAndReset)
{
    auto good_key = GenerateKey("AES-256");
    auto short_key = ImportKey("AES-128", Bytes(16U, 0x00U));
    ASSERT_NE(good_key, nullptr);
    ASSERT_NE(short_key, nullptr);
    auto handler = MakeOpenSslAeadHandler("AES-256-GCM");
    ASSERT_TRUE(handler->InitializeContext(InitParams(*good_key, CipherDirection::kEncrypt)).has_value());
    const Bytes nonce(12U, 0x01U);
    ASSERT_TRUE(handler->InitAead(In(nonce)).has_value());

    const auto reinitialized = handler->InitializeContext(InitParams(*short_key, CipherDirection::kEncrypt));

    ASSERT_FALSE(reinitialized.has_value());
    EXPECT_EQ(reinitialized.error(), common::DaemonErrorCode::kIncompatibleKeyType);
    const auto init = handler->InitAead(In(nonce));
    ASSERT_FALSE(init.has_value());
    EXPECT_EQ(init.error(), common::DaemonErrorCode::kStreamNotInitialized);
    EXPECT_FALSE(handler->Reset().has_value());
}

/// A re-initialisation without a direction also drops the earlier key and direction.
TEST_F(ProviderAeadTest, HandlerReinitialisedWithoutDirectionRefusesInitAndReset)
{
    auto key = GenerateKey("AES-256");
    ASSERT_NE(key, nullptr);
    auto handler = MakeOpenSslAeadHandler("AES-256-GCM");
    ASSERT_TRUE(handler->InitializeContext(InitParams(*key, CipherDirection::kEncrypt)).has_value());
    const Bytes nonce(12U, 0x01U);
    ASSERT_TRUE(handler->InitAead(In(nonce)).has_value());
    auto no_direction = InitParams(*key, CipherDirection::kEncrypt);
    no_direction.context_creation_params.clear();

    const auto reinitialized = handler->InitializeContext(no_direction);

    ASSERT_FALSE(reinitialized.has_value());
    EXPECT_EQ(reinitialized.error(), common::DaemonErrorCode::kInvalidArgument);
    const auto init = handler->InitAead(In(nonce));
    ASSERT_FALSE(init.has_value());
    EXPECT_EQ(init.error(), common::DaemonErrorCode::kStreamNotInitialized);
    EXPECT_FALSE(handler->Reset().has_value());
}

/// The handler checks its row itself, so a direct construction for a non-AEAD row cannot reach EVP.
TEST_F(ProviderAeadTest, HandlerForCbcRowRefusesInitializeContext)
{
    auto key = GenerateKey("AES-256");
    ASSERT_NE(key, nullptr);
    auto handler = MakeOpenSslAeadHandler("AES-256-CBC");

    const auto initialized = handler->InitializeContext(InitParams(*key, CipherDirection::kEncrypt));

    ASSERT_FALSE(initialized.has_value());
    EXPECT_EQ(initialized.error(), common::DaemonErrorCode::kUnsupportedAlgorithm);
}

/// Shuts the shared provider down after the last suite.
class ProviderEnvironment final : public ::testing::Environment
{
  public:
    void TearDown() override
    {
        ProviderAeadTestBase::ShutdownProvider();
    }
};

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    ::testing::AddGlobalTestEnvironment(new ProviderEnvironment);
    return RUN_ALL_TESTS();
}
