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

#include <gtest/gtest.h>

#include <cstdint>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#include "score/crypto/src/daemon/common/actors.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/cipher_padding.hpp"
#include "score/crypto/src/daemon/common/context/context_mode.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_factory.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_handler.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"
#include "score/crypto/src/daemon/provider/handler/i_crypto_handler_factory.hpp"
#include "score/crypto/src/daemon/provider/handler/operations/cipher_handler_operations.hpp"
#include "score/crypto/src/daemon/provider/i_provider.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/provider_openssl.hpp"
#include "score/crypto/types/common.hpp"
#include "score/crypto/types/key.hpp"
#include "score/tests/utility/test_utility.hpp"

namespace common = score::crypto::daemon::common;
namespace key_management = score::crypto::daemon::key_management;
namespace provider = score::crypto::daemon::provider;
namespace handler = score::crypto::daemon::provider::handler;
namespace cipher_ops = handler::cipher_handler_operations;

namespace
{

using Bytes = std::vector<std::uint8_t>;
using ExecuteResult = score::crypto::Expected<common::ResponseParameters, common::DaemonErrorCode>;
using score::crypto::CipherDirection;
using score::crypto::CipherPadding;

constexpr std::string_view kAlgorithm{"AES-128-CBC"};
constexpr std::size_t kBlockSize = 16U;

/// Reads @p name from the AES-128-CBC vectors, which score/tests/test_vectors/block_cipher/CBC-AES128/reference.md
/// describes. Vector 1 is one block without padding.
Bytes ReadVector(const char* name)
{
    return tests::utility::read_bin(std::string{"score/tests/test_vectors/block_cipher/CBC-AES128/"} + name);
}

score::cpp::span<const std::uint8_t> In(const Bytes& buffer)
{
    return score::cpp::span<const std::uint8_t>{buffer.data(), buffer.size()};
}

score::cpp::span<std::uint8_t> Out(Bytes& buffer)
{
    return score::cpp::span<std::uint8_t>{buffer.data(), buffer.size()};
}

class ProviderCipherTest : public ::testing::Test
{
  protected:
    static void SetUpTestSuite()
    {
        provider_ = std::make_shared<provider::score_provider::openssl::OpenSSL>();
        ASSERT_TRUE(provider_->Initialize(provider::ProviderInitContext{0, "OPENSSL"}));
        auto key_factory = provider_->GetKeyFactory();
        ASSERT_NE(key_factory, nullptr);

        const auto key_bytes = ReadVector("vector1_key.bin");
        ASSERT_EQ(key_bytes.size(), kBlockSize);
        key_management::KeyImportRequest request{};
        request.key_data = key_bytes.data();
        request.key_data_size = key_bytes.size();
        request.algorithm = Algorithm();
        request.permissions = score::crypto::KeyOperationPermission::kDataProtection;
        auto imported = key_factory->ImportKey(request);
        ASSERT_TRUE(imported.has_value());
        key_ = std::move(imported.value());
    }

    static void TearDownTestSuite()
    {
        if (key_ != nullptr)
        {
            static_cast<void>(key_->Release());
            key_.reset();
        }
        if (provider_ != nullptr)
        {
            provider_->Shutdown();
            provider_.reset();
        }
    }

    void SetUp() override
    {
        ASSERT_NE(key_, nullptr);
        iv_ = ReadVector("vector1_iv.bin");
        plaintext_ = ReadVector("vector1_plaintext.bin");
        ciphertext_ = ReadVector("vector1_ciphertext.bin");
        // A missing vector file reads as empty.
        ASSERT_EQ(iv_.size(), kBlockSize);
        ASSERT_EQ(plaintext_.size(), kBlockSize);
        ASSERT_EQ(ciphertext_.size(), kBlockSize);

        auto handler_factory = provider_->GetCryptoHandlerFactory();
        ASSERT_NE(handler_factory, nullptr);
        auto created = handler_factory->CreateHandler("CIPHER", Algorithm());
        ASSERT_TRUE(created.has_value());
        cipher_ = created.value();
        ASSERT_NE(cipher_, nullptr);
    }

    static score::crypto::AlgorithmDescriptor Algorithm()
    {
        return score::crypto::GetAlgorithmDescriptor(kAlgorithm).value();
    }

    /// Initializes cipher_ with CTX_CREATE parameters whose string entry is destroyed before this function returns, as
    /// the request is in the daemon.
    void InitializeFromTransientRequest(CipherDirection direction, CipherPadding padding)
    {
        const auto algorithm = std::make_unique<std::string>(kAlgorithm);
        common::InitializationParams params;
        params.provider_id = provider_->GetProviderId();
        params.context_node_id = 1U;
        params.key_node_id = 1U;
        params.bound_key_handler = key_.get();
        params.context_creation_params.resize(common::kCipherPaddingParamIndex + 1U);
        params.context_creation_params[1U] = std::string_view{*algorithm};
        params.context_creation_params[common::kContextModeParamIndex] =
            static_cast<std::uint8_t>(common::ToContextMode(direction));
        params.context_creation_params[common::kCipherPaddingParamIndex] = static_cast<std::uint8_t>(padding);
        ASSERT_TRUE(cipher_->InitializeContext(params).has_value());
    }

    ExecuteResult Execute(common::OperationAction action, common::RequestParameters request = {})
    {
        return cipher_->Execute({common::actors::OP_ACTOR_CIPHER_HANDLER, action}, request);
    }

    /// Runs @p input through a single-shot and expects exactly @p expected.
    void ExpectSingleShot(const Bytes& input, const Bytes& expected)
    {
        Bytes output(input.size() + kBlockSize);
        const auto result = Execute(cipher_ops::CIPHER_SS, {In(iv_), In(input), Out(output)});
        ASSERT_TRUE(result.has_value());
        ASSERT_EQ(result.value().size(), 1U);
        const auto* const written = std::get_if<std::uint64_t>(&result.value().front());
        ASSERT_NE(written, nullptr);
        ASSERT_EQ(*written, expected.size());
        output.resize(expected.size());
        EXPECT_EQ(output, expected);
    }

    /// Opens a stream and feeds it @p input, so that Reset() has state to discard.
    void OpenStream(const Bytes& input)
    {
        ASSERT_TRUE(Execute(cipher_ops::CIPHER_INIT, {In(iv_)}).has_value());
        Bytes output(input.size() + kBlockSize);
        ASSERT_TRUE(Execute(cipher_ops::CIPHER_UPDATE, {In(input), Out(output)}).has_value());
    }

    Bytes iv_;
    Bytes plaintext_;
    Bytes ciphertext_;
    static std::shared_ptr<provider::IProvider> provider_;
    static key_management::IKeyHandler::Sptr key_;
    common::Handler::Sptr cipher_;
};

std::shared_ptr<provider::IProvider> ProviderCipherTest::provider_;
key_management::IKeyHandler::Sptr ProviderCipherTest::key_;

// Decryption without padding differs from the handler's defaults in both settings, so losing either one is visible.
TEST_F(ProviderCipherTest, ResetKeepsKeyDirectionAndPaddingAfterTheCreationRequestIsGone)
{
    ASSERT_NO_FATAL_FAILURE(InitializeFromTransientRequest(CipherDirection::kDecrypt, CipherPadding::kNone));
    ASSERT_NO_FATAL_FAILURE(OpenStream(ciphertext_));

    // The second reset shows that the first one kept everything the next one needs.
    ASSERT_TRUE(Execute(cipher_ops::CIPHER_RESET).has_value());
    ASSERT_TRUE(Execute(cipher_ops::CIPHER_RESET).has_value());

    ExpectSingleShot(ciphertext_, plaintext_);
}

TEST_F(ProviderCipherTest, ResetKeepsEncryptionWithoutPadding)
{
    ASSERT_NO_FATAL_FAILURE(InitializeFromTransientRequest(CipherDirection::kEncrypt, CipherPadding::kNone));
    ASSERT_NO_FATAL_FAILURE(OpenStream(plaintext_));

    ASSERT_TRUE(Execute(cipher_ops::CIPHER_RESET).has_value());

    ExpectSingleShot(plaintext_, ciphertext_);
}

TEST_F(ProviderCipherTest, ResetWithoutABoundKeyIsRejected)
{
    const auto result = cipher_->Reset();
    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), common::DaemonErrorCode::kInvalidArgument);
}

}  // namespace
