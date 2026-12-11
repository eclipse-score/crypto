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

/// @file score_api_aead_test.cpp
/// @brief Authenticated encryption (AES-GCM) through the score::crypto API.
///
/// Known-answer tests import the key of each NIST CAVP record under TEST_VECTORS_DIR/aead.
/// The remaining cases use a generated key and check the round trip, tamper detection and misuse handling.

#include "score/crypto/common/crypto_resource_guard.hpp"
#include "score/crypto/config/aead_context_config.hpp"
#include "score/crypto/config/key_management_context_config.hpp"
#include "score/crypto/config/key_operation_params.hpp"
#include "score/crypto/contexts/i_aead_context.hpp"
#include "score/crypto/contexts/i_key_management_context.hpp"
#include "score/crypto/crypto_stack_factory.hpp"
#include "score/crypto/i_crypto_context.hpp"
#include "score/crypto/i_crypto_stack.hpp"
#include "score/crypto/types/common.hpp"

#include <gtest/gtest.h>

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <fstream>
#include <iterator>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

using namespace score::crypto;

namespace
{

using Bytes = std::vector<std::uint8_t>;
using ConstSpan = score::cpp::span<const std::uint8_t>;
using MutableSpan = score::cpp::span<std::uint8_t>;

constexpr std::size_t kTagSize = 16U;
constexpr std::size_t kNonceSize = 12U;

Bytes FromHex(const std::string& hex)
{
    Bytes out;
    out.reserve(hex.size() / 2U);
    for (std::size_t i = 0U; (i + 1U) < hex.size(); i += 2U)
    {
        out.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(i, 2U), nullptr, 16)));
    }
    return out;
}

ConstSpan In(const Bytes& bytes)
{
    return ConstSpan{bytes.data(), bytes.size()};
}

MutableSpan Out(Bytes& bytes)
{
    return MutableSpan{bytes.data(), bytes.size()};
}

// =========================================================================
// Fixture
// =========================================================================

class AeadTest : public ::testing::Test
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

        KeyManagementContextConfig key_mgmt_config;
        key_mgmt_config.SetProviderType(ProviderType::kSoftware);
        auto key_mgmt_result = m_ctx->CreateKeyManagementContext(key_mgmt_config);
        ASSERT_TRUE(key_mgmt_result.has_value()) << "Failed to create key management context";
        m_key_mgmt = std::move(key_mgmt_result.value());
    }

    std::optional<CryptoResourceGuard> ImportKey(const std::string& algorithm, const Bytes& key_bytes)
    {
        ImportKeyParams params;
        params.SetKeyData(key_bytes.data(), key_bytes.size())
            .SetFormat(FormatType::kRaw)
            .SetAlgorithm(algorithm)
            .SetPermissions(KeyOperationPermission::kEncrypt | KeyOperationPermission::kDecrypt);
        auto result = m_key_mgmt->ImportKey(params);
        EXPECT_TRUE(result.has_value()) << "ImportKey failed for " << algorithm;
        if (!result.has_value())
        {
            return std::nullopt;
        }
        return std::move(result.value());
    }

    std::optional<CryptoResourceGuard> GenerateKey(const std::string& algorithm)
    {
        GenerateKeyParams params;
        params.SetAlgorithm(algorithm).SetPermissions(KeyOperationPermission::kEncrypt |
                                                      KeyOperationPermission::kDecrypt);
        auto result = m_key_mgmt->GenerateKey(params);
        EXPECT_TRUE(result.has_value()) << "GenerateKey failed for " << algorithm;
        if (!result.has_value())
        {
            return std::nullopt;
        }
        return std::move(result.value());
    }

    std::unique_ptr<IAeadContext> MakeAead(const std::string& algorithm,
                                           const CryptoResourceGuard& key,
                                           CipherDirection direction)
    {
        AeadContextConfig config;
        config.SetAlgorithm(algorithm).SetKey(key).SetDirection(direction).SetProviderType(ProviderType::kSoftware);
        auto result = m_ctx->CreateAeadContext(config);
        EXPECT_TRUE(result.has_value()) << "CreateAeadContext failed for " << algorithm;
        if (!result.has_value())
        {
            return nullptr;
        }
        return std::move(result.value());
    }

    std::unique_ptr<ICryptoStack> m_stack;
    std::unique_ptr<ICryptoContext> m_ctx;
    std::unique_ptr<IKeyManagementContext> m_key_mgmt;
};

/// Streaming encryption: AAD in two pieces, payload in uneven chunks.
void StreamEncrypt(IAeadContext& aead,
                   const Bytes& nonce,
                   const Bytes& aad,
                   const Bytes& plaintext,
                   Bytes& ciphertext,
                   Bytes& tag)
{
    ASSERT_TRUE(aead.Init(In(nonce)).has_value()) << "Init failed";
    const std::size_t aad_split = aad.size() / 3U;
    ASSERT_TRUE(aead.UpdateAad(ConstSpan{aad.data(), aad_split}).has_value()) << "UpdateAad (1) failed";
    ASSERT_TRUE(aead.UpdateAad(ConstSpan{aad.data() + aad_split, aad.size() - aad_split}).has_value())
        << "UpdateAad (2) failed";

    ciphertext.assign(plaintext.size(), 0U);
    std::size_t offset = 0U;
    for (const std::size_t chunk : {std::size_t{7U}, std::size_t{17U}, plaintext.size()})
    {
        const std::size_t length = std::min(chunk, plaintext.size() - offset);
        auto written =
            aead.Update(ConstSpan{plaintext.data() + offset, length}, MutableSpan{ciphertext.data() + offset, length});
        ASSERT_TRUE(written.has_value()) << "Update failed";
        ASSERT_EQ(written.value(), length) << "GCM writes as many bytes as it reads";
        offset += length;
    }

    tag.assign(kTagSize, 0U);
    auto trailing = aead.Finalize(MutableSpan{}, Out(tag));
    ASSERT_TRUE(trailing.has_value()) << "Finalize failed";
    EXPECT_EQ(trailing.value(), 0U) << "GCM finalization writes no payload";
}

/// Runs a streaming decryption ending in VerifyAndFinalize and stores its verdict in @p authentic.
void StreamDecrypt(IAeadContext& aead,
                   const Bytes& nonce,
                   const Bytes& aad,
                   const Bytes& ciphertext,
                   const Bytes& tag,
                   Bytes& plaintext,
                   bool& authentic)
{
    ASSERT_TRUE(aead.Init(In(nonce)).has_value()) << "Init failed";
    ASSERT_TRUE(aead.UpdateAad(In(aad)).has_value()) << "UpdateAad failed";
    plaintext.assign(ciphertext.size(), 0U);
    auto written = aead.Update(In(ciphertext), Out(plaintext));
    ASSERT_TRUE(written.has_value()) << "Update failed";
    ASSERT_EQ(written.value(), ciphertext.size());
    auto verified = aead.VerifyAndFinalize(MutableSpan{}, In(tag));
    ASSERT_TRUE(verified.has_value()) << "VerifyAndFinalize failed";
    authentic = verified.value();
}

// =========================================================================
// NIST CAVP GCM records
// =========================================================================

constexpr std::size_t kCavpAcceptedPerKeySize = 6U;
constexpr std::size_t kCavpRejectedPerKeySize = 2U;
constexpr std::size_t kCavpKeySizes = 3U;

/// Resolves a test-vector path against the deployment layout.
///
/// The ITF harness deploys the vectors under the install directory and points TEST_VECTORS_DIR at them.
/// The fallback is the harness's default location, so the binary also runs by hand on a deployed target.
std::string GetTestVectorPath(const std::string_view relative_path)
{
    const char* dir = std::getenv("TEST_VECTORS_DIR");
    return std::string{dir != nullptr ? dir : "/opt/crypto/share/test_vectors"} + std::string{relative_path};
}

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

struct CavpRecord
{
    std::string name;
    std::string algorithm;
    Bytes key;
    Bytes nonce;
    Bytes aad;
    Bytes plaintext;  ///< Empty for a rejected record.
    Bytes ciphertext;
    Bytes tag;
};

/// Records whose files are missing are left out.
/// NistCavpVectorsAreDeployed counts them.
std::vector<CavpRecord> CavpRecords(const std::string& record_prefix, std::size_t count, bool accepted)
{
    std::vector<CavpRecord> records;
    for (const char* bits : {"128", "192", "256"})
    {
        for (std::size_t i = 1U; i <= count; ++i)
        {
            const std::string record = record_prefix + std::to_string(i);
            const std::string base = GetTestVectorPath("/aead/GCM-AES") + bits + "/" + record + "_";
            const auto key = ReadVectorFile(base + "key.bin");
            const auto nonce = ReadVectorFile(base + "iv.bin");
            const auto aad = ReadVectorFile(base + "aad.bin");
            const auto ciphertext = ReadVectorFile(base + "ciphertext.bin");
            const auto tag = ReadVectorFile(base + "tag.bin");
            const auto plaintext = accepted ? ReadVectorFile(base + "plaintext.bin") : std::optional<Bytes>{Bytes{}};
            if (!key || !nonce || !aad || !ciphertext || !tag || !plaintext)
            {
                continue;
            }
            records.push_back({std::string{"AES"} + bits + "_" + record,
                               std::string{"AES-"} + bits + "-GCM",
                               *key,
                               *nonce,
                               *aad,
                               *plaintext,
                               *ciphertext,
                               *tag});
        }
    }
    return records;
}

std::vector<CavpRecord> CavpAcceptedRecords()
{
    return CavpRecords("vector", kCavpAcceptedPerKeySize, true);
}

/// Records CAVP marks FAIL: their tag does not authenticate.
std::vector<CavpRecord> CavpRejectedRecords()
{
    return CavpRecords("fail", kCavpRejectedPerKeySize, false);
}

class AeadCavpTest : public AeadTest, public ::testing::WithParamInterface<CavpRecord>
{
};

TEST_P(AeadCavpTest, MatchesNistRecord)
{
    const auto& record = GetParam();
    auto key = ImportKey(record.algorithm, record.key);
    ASSERT_TRUE(key.has_value());
    auto encrypt = MakeAead(record.algorithm, *key, CipherDirection::kEncrypt);
    auto decrypt = MakeAead(record.algorithm, *key, CipherDirection::kDecrypt);
    ASSERT_NE(encrypt, nullptr);
    ASSERT_NE(decrypt, nullptr);
    EXPECT_EQ(encrypt->GetTagSize(), kTagSize);

    Bytes ciphertext(record.plaintext.size());
    Bytes tag(kTagSize);
    auto written =
        encrypt->EncryptSingleShot(In(record.nonce), In(record.aad), In(record.plaintext), Out(ciphertext), Out(tag));
    ASSERT_TRUE(written.has_value()) << "EncryptSingleShot failed";
    EXPECT_EQ(written.value(), record.plaintext.size());
    EXPECT_EQ(ciphertext, record.ciphertext);
    EXPECT_EQ(tag, record.tag);

    Bytes stream_ciphertext;
    Bytes stream_tag;
    ASSERT_NO_FATAL_FAILURE(
        StreamEncrypt(*encrypt, record.nonce, record.aad, record.plaintext, stream_ciphertext, stream_tag));
    EXPECT_EQ(stream_ciphertext, record.ciphertext);
    EXPECT_EQ(stream_tag, record.tag);

    Bytes recovered(record.ciphertext.size());
    auto authentic = decrypt->DecryptSingleShot(
        In(record.nonce), In(record.aad), In(record.ciphertext), In(record.tag), Out(recovered));
    ASSERT_TRUE(authentic.has_value()) << "DecryptSingleShot failed";
    EXPECT_TRUE(authentic.value());
    EXPECT_EQ(recovered, record.plaintext);

    Bytes stream_recovered;
    bool stream_authentic = false;
    ASSERT_NO_FATAL_FAILURE(StreamDecrypt(
        *decrypt, record.nonce, record.aad, record.ciphertext, record.tag, stream_recovered, stream_authentic));
    EXPECT_TRUE(stream_authentic);
    EXPECT_EQ(stream_recovered, record.plaintext);
}

INSTANTIATE_TEST_SUITE_P(NistCavp,
                         AeadCavpTest,
                         ::testing::ValuesIn(CavpAcceptedRecords()),
                         [](const testing::TestParamInfo<CavpRecord>& info) {
                             return info.param.name;
                         });

class AeadCavpRejectTest : public AeadCavpTest
{
};

TEST_P(AeadCavpRejectTest, DecryptReportsMismatchAndReleasesNoPlaintext)
{
    const auto& record = GetParam();
    auto key = ImportKey(record.algorithm, record.key);
    ASSERT_TRUE(key.has_value());
    auto decrypt = MakeAead(record.algorithm, *key, CipherDirection::kDecrypt);
    ASSERT_NE(decrypt, nullptr);

    Bytes recovered(record.ciphertext.size(), 0xEEU);
    auto authentic = decrypt->DecryptSingleShot(
        In(record.nonce), In(record.aad), In(record.ciphertext), In(record.tag), Out(recovered));
    ASSERT_TRUE(authentic.has_value()) << "DecryptSingleShot failed";
    EXPECT_FALSE(authentic.value());
    // A pool or in-band output is never written back.
    // A bulk one is zeroed.
    const bool untouched = recovered == Bytes(record.ciphertext.size(), 0xEEU);
    const bool wiped = recovered == Bytes(record.ciphertext.size(), 0x00U);
    EXPECT_TRUE(untouched || wiped) << "Unauthenticated plaintext reached the caller";

    Bytes stream_recovered;
    bool stream_authentic = true;
    ASSERT_NO_FATAL_FAILURE(StreamDecrypt(
        *decrypt, record.nonce, record.aad, record.ciphertext, record.tag, stream_recovered, stream_authentic));
    EXPECT_FALSE(stream_authentic);
}

INSTANTIATE_TEST_SUITE_P(NistCavp,
                         AeadCavpRejectTest,
                         ::testing::ValuesIn(CavpRejectedRecords()),
                         [](const testing::TestParamInfo<CavpRecord>& info) {
                             return info.param.name;
                         });

// The CAVP suites skip a record whose files are missing, so an undeployed vector directory shows up here.
TEST(AeadCavpVectors, NistCavpVectorsAreDeployed)
{
    EXPECT_EQ(CavpAcceptedRecords().size(), kCavpAcceptedPerKeySize * kCavpKeySizes);
    EXPECT_EQ(CavpRejectedRecords().size(), kCavpRejectedPerKeySize * kCavpKeySizes);
}

// =========================================================================
// Tamper detection
// =========================================================================

class AeadTamperTest : public AeadTest
{
  protected:
    void SetUp() override
    {
        AeadTest::SetUp();
        ASSERT_FALSE(HasFatalFailure());
        m_key = GenerateKey("AES-256");
        ASSERT_TRUE(m_key.has_value());
        m_encrypt = MakeAead("AES-256-GCM", *m_key, CipherDirection::kEncrypt);
        m_decrypt = MakeAead("AES-256-GCM", *m_key, CipherDirection::kDecrypt);
        ASSERT_NE(m_encrypt, nullptr);
        ASSERT_NE(m_decrypt, nullptr);

        m_ciphertext.assign(m_plaintext.size(), 0U);
        m_tag.assign(kTagSize, 0U);
        auto written =
            m_encrypt->EncryptSingleShot(In(m_nonce), In(m_aad), In(m_plaintext), Out(m_ciphertext), Out(m_tag));
        ASSERT_TRUE(written.has_value()) << "EncryptSingleShot failed";
    }

    /// Decrypts in one shot into a buffer pre-filled with a marker byte.
    /// A rejected message must leave none of the plaintext in the buffer.
    void ExpectRejected(const Bytes& aad, const Bytes& ciphertext, const Bytes& tag)
    {
        Bytes output(ciphertext.size(), 0xEEU);
        auto authentic = m_decrypt->DecryptSingleShot(In(m_nonce), In(aad), In(ciphertext), In(tag), Out(output));
        ASSERT_TRUE(authentic.has_value()) << "A forged message is a verdict, not an error";
        EXPECT_FALSE(authentic.value());
        const bool untouched = std::all_of(output.begin(), output.end(), [](std::uint8_t b) {
            return b == 0xEEU;
        });
        const bool wiped = std::all_of(output.begin(), output.end(), [](std::uint8_t b) {
            return b == 0U;
        });
        EXPECT_TRUE(untouched || wiped) << "Unauthenticated plaintext reached the caller";

        Bytes recovered;
        bool stream_authentic = true;
        ASSERT_NO_FATAL_FAILURE(StreamDecrypt(*m_decrypt, m_nonce, aad, ciphertext, tag, recovered, stream_authentic));
        EXPECT_FALSE(stream_authentic);
    }

    const Bytes m_nonce{FromHex("000102030405060708090a0b")};
    const Bytes m_aad{FromHex("a0a1a2a3a4a5a6a7a8a9")};
    const Bytes m_plaintext{
        FromHex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b391aafd255")};
    std::optional<CryptoResourceGuard> m_key;
    std::unique_ptr<IAeadContext> m_encrypt;
    std::unique_ptr<IAeadContext> m_decrypt;
    Bytes m_ciphertext;
    Bytes m_tag;
};

TEST_F(AeadTamperTest, GeneratedKeyRoundTrips)
{
    Bytes recovered(m_ciphertext.size());
    auto authentic = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), In(m_ciphertext), In(m_tag), Out(recovered));
    ASSERT_TRUE(authentic.has_value());
    EXPECT_TRUE(authentic.value());
    EXPECT_EQ(recovered, m_plaintext);
    EXPECT_NE(m_ciphertext, m_plaintext);
}

TEST_F(AeadTamperTest, FlippedTagBitIsRejected)
{
    Bytes tag = m_tag;
    tag.back() ^= 0x01U;
    ExpectRejected(m_aad, m_ciphertext, tag);
}

TEST_F(AeadTamperTest, FlippedCiphertextBitIsRejected)
{
    Bytes ciphertext = m_ciphertext;
    ciphertext.front() ^= 0x80U;
    ExpectRejected(m_aad, ciphertext, m_tag);
}

TEST_F(AeadTamperTest, ChangedAadIsRejected)
{
    Bytes aad = m_aad;
    aad[3] ^= 0x10U;
    ExpectRejected(aad, m_ciphertext, m_tag);
}

TEST_F(AeadTamperTest, MissingAadIsRejected)
{
    ExpectRejected(Bytes{}, m_ciphertext, m_tag);
}

TEST_F(AeadTamperTest, ContextIsReusableAfterRejection)
{
    Bytes tag = m_tag;
    tag.front() ^= 0x01U;
    Bytes output(m_ciphertext.size());
    auto rejected = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), In(m_ciphertext), In(tag), Out(output));
    ASSERT_TRUE(rejected.has_value());
    EXPECT_FALSE(rejected.value());

    auto accepted = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), In(m_ciphertext), In(m_tag), Out(output));
    ASSERT_TRUE(accepted.has_value());
    EXPECT_TRUE(accepted.value());
    EXPECT_EQ(output, m_plaintext);
}

/// An output in registered bulk shared memory receives plaintext before the tag check.
/// A rejected message zeroes it, also when the decryption runs in place.
TEST_F(AeadTamperTest, BulkOutputIsZeroedOnRejectionAndHoldsPlaintextOnMatch)
{
    auto allocator = m_stack->GetMemoryAllocator();
    ASSERT_TRUE(allocator.has_value()) << "No memory allocator";
    constexpr std::size_t kRegionSize = 4096U;
    constexpr std::size_t kOutputOffset = 2048U;
    auto region_result = allocator.value()->Allocate(kRegionSize);
    ASSERT_TRUE(region_result.has_value()) << "Failed to allocate a bulk region";
    auto region = std::move(region_result).value();
    const MutableSpan whole = region->AsWritableSpan();
    const MutableSpan ciphertext = whole.subspan(0U, m_ciphertext.size());
    const MutableSpan output = whole.subspan(kOutputOffset, m_ciphertext.size());
    const auto is_zero = [](const MutableSpan span) {
        return std::all_of(span.begin(), span.end(), [](std::uint8_t b) {
            return b == 0U;
        });
    };
    std::copy(m_ciphertext.begin(), m_ciphertext.end(), ciphertext.begin());

    Bytes forged_tag = m_tag;
    forged_tag.back() ^= 0x01U;
    std::fill(output.begin(), output.end(), std::uint8_t{0xEEU});
    auto rejected = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), ciphertext, In(forged_tag), output);
    ASSERT_TRUE(rejected.has_value());
    EXPECT_FALSE(rejected.value());
    EXPECT_TRUE(is_zero(output)) << "A rejected message left bytes in the bulk output";

    auto accepted = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), ciphertext, In(m_tag), output);
    ASSERT_TRUE(accepted.has_value());
    EXPECT_TRUE(accepted.value());
    EXPECT_TRUE(std::equal(output.begin(), output.end(), m_plaintext.begin(), m_plaintext.end()));

    auto in_place = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), ciphertext, In(forged_tag), ciphertext);
    ASSERT_TRUE(in_place.has_value());
    EXPECT_FALSE(in_place.value());
    EXPECT_TRUE(is_zero(ciphertext)) << "An in-place rejection left bytes in the bulk region";
}

// =========================================================================
// Misuse
// =========================================================================

/// The client-visible code of a failed call.
/// The daemon maps its own codes through ToCryptoErrorCode().
template <typename T>
std::optional<score::result::ErrorCode> ErrorOf(const score::Result<T>& result)
{
    if (result.has_value())
    {
        return std::nullopt;
    }
    return *result.error();
}

constexpr score::result::ErrorCode Code(CryptoErrorCode code)
{
    return static_cast<score::result::ErrorCode>(code);
}

TEST_F(AeadTamperTest, InitWithoutNonceIsUnsupported)
{
    auto result = m_encrypt->Init(std::nullopt);
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(*result.error(), static_cast<score::result::ErrorCode>(CryptoErrorCode::kUnsupportedOperation));
}

TEST_F(AeadTamperTest, WrongNonceLengthIsRefused)
{
    const Bytes long_nonce(16U, 0x01U);
    EXPECT_EQ(ErrorOf(m_encrypt->Init(In(long_nonce))), Code(CryptoErrorCode::kInvalidArgument));

    Bytes ciphertext(m_plaintext.size());
    Bytes tag(kTagSize);
    EXPECT_EQ(
        ErrorOf(m_encrypt->EncryptSingleShot(In(long_nonce), In(m_aad), In(m_plaintext), Out(ciphertext), Out(tag))),
        Code(CryptoErrorCode::kInvalidArgument));
}

TEST_F(AeadTamperTest, TruncatedTagIsRefused)
{
    const Bytes short_tag(m_tag.begin(), m_tag.begin() + 12);
    Bytes output(m_ciphertext.size());
    EXPECT_EQ(
        ErrorOf(m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), In(m_ciphertext), In(short_tag), Out(output))),
        Code(CryptoErrorCode::kInvalidArgument));
}

TEST_F(AeadTamperTest, OperationsOfTheOtherDirectionAreRefused)
{
    Bytes output(m_plaintext.size());
    Bytes tag(kTagSize);
    EXPECT_EQ(ErrorOf(m_decrypt->EncryptSingleShot(In(m_nonce), In(m_aad), In(m_plaintext), Out(output), Out(tag))),
              Code(CryptoErrorCode::kInvalidOperation));
    EXPECT_EQ(ErrorOf(m_encrypt->DecryptSingleShot(In(m_nonce), In(m_aad), In(m_ciphertext), In(m_tag), Out(output))),
              Code(CryptoErrorCode::kInvalidOperation));

    ASSERT_TRUE(m_decrypt->Init(In(m_nonce)).has_value());
    EXPECT_EQ(ErrorOf(m_decrypt->Finalize(MutableSpan{}, Out(tag))), Code(CryptoErrorCode::kInvalidOperation));
    ASSERT_TRUE(m_encrypt->Init(In(m_nonce)).has_value());
    EXPECT_EQ(ErrorOf(m_encrypt->VerifyAndFinalize(MutableSpan{}, In(m_tag))),
              Code(CryptoErrorCode::kInvalidOperation));
}

TEST_F(AeadTamperTest, AadAfterPayloadIsRefused)
{
    ASSERT_TRUE(m_encrypt->Init(In(m_nonce)).has_value());
    Bytes output(m_plaintext.size());
    ASSERT_TRUE(m_encrypt->Update(In(m_plaintext), Out(output)).has_value());
    // The daemon's kInvalidStreamOperation reaches the client as kInvalidOperation.
    EXPECT_EQ(ErrorOf(m_encrypt->UpdateAad(In(m_aad))), Code(CryptoErrorCode::kInvalidOperation));
}

TEST_F(AeadTamperTest, SingleShotDuringStreamIsRefusedUntilReset)
{
    ASSERT_TRUE(m_encrypt->Init(In(m_nonce)).has_value());
    Bytes ciphertext(m_plaintext.size());
    Bytes tag(kTagSize);
    // The daemon's kOperationInProgress reaches the client as kInvalidOperation.
    EXPECT_EQ(ErrorOf(m_encrypt->EncryptSingleShot(In(m_nonce), In(m_aad), In(m_plaintext), Out(ciphertext), Out(tag))),
              Code(CryptoErrorCode::kInvalidOperation));

    ASSERT_TRUE(m_encrypt->Reset().has_value());
    auto written = m_encrypt->EncryptSingleShot(In(m_nonce), In(m_aad), In(m_plaintext), Out(ciphertext), Out(tag));
    ASSERT_TRUE(written.has_value());
    EXPECT_EQ(ciphertext, m_ciphertext);
    EXPECT_EQ(tag, m_tag);
}

TEST_F(AeadTamperTest, EmptyMessageAuthenticatesAadOnly)
{
    Bytes tag(kTagSize);
    auto written = m_encrypt->EncryptSingleShot(In(m_nonce), In(m_aad), ConstSpan{}, MutableSpan{}, Out(tag));
    ASSERT_TRUE(written.has_value()) << written.error().Message();
    EXPECT_EQ(written.value(), 0U);

    auto authentic = m_decrypt->DecryptSingleShot(In(m_nonce), In(m_aad), ConstSpan{}, In(tag), MutableSpan{});
    ASSERT_TRUE(authentic.has_value());
    EXPECT_TRUE(authentic.value());
}

TEST_F(AeadTamperTest, CbcAlgorithmIsNotAnAead)
{
    AeadContextConfig config;
    config.SetAlgorithm("AES-256-CBC")
        .SetKey(*m_key)
        .SetDirection(CipherDirection::kEncrypt)
        .SetProviderType(ProviderType::kSoftware);
    // The OpenSSL handler factory refuses the row.
    // The arbiter passes its code through.
    EXPECT_EQ(ErrorOf(m_ctx->CreateAeadContext(config)), Code(CryptoErrorCode::kUnsupportedAlgorithm));
}

#ifdef SCORE_CRYPTO_HARDWARE_BACKEND_ENABLED
/// The PKCS#11 provider serves no AEAD.
/// With no fallback the request is refused.
TEST_F(AeadTest, HardwareProviderRefusesAead)
{
    KeyManagementContextConfig key_mgmt_config;
    key_mgmt_config.SetProviderType(ProviderType::kHardware);
    auto key_mgmt = m_ctx->CreateKeyManagementContext(key_mgmt_config);
    ASSERT_TRUE(key_mgmt.has_value());

    GenerateKeyParams params;
    params.SetAlgorithm("AES-256").SetPermissions(KeyOperationPermission::kEncrypt | KeyOperationPermission::kDecrypt);
    auto key = key_mgmt.value()->GenerateKey(params);
    ASSERT_TRUE(key.has_value());

    AeadContextConfig config;
    config.SetAlgorithm("AES-256-GCM")
        .SetKey(key.value())
        .SetDirection(CipherDirection::kEncrypt)
        .SetProviderType(ProviderType::kHardware);
    // The PKCS#11 handler factory refuses the AEAD context type.
    // The arbiter passes its code through.
    EXPECT_EQ(ErrorOf(m_ctx->CreateAeadContext(config)), Code(CryptoErrorCode::kUnsupportedOperation));
}
#endif

}  // namespace

int main(int argc, char** argv)
{
    ::testing::InitGoogleTest(&argc, argv);
    return RUN_ALL_TESTS();
}
