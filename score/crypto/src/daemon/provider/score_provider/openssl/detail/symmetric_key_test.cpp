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

/// @file symmetric_key_test.cpp
/// @brief Verifies which bound keys BoundSymmetricKey() returns to the cipher and AEAD handlers.

#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/symmetric_key.hpp"

#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_handler.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_handler.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <variant>
#include <vector>

namespace
{

namespace common = score::crypto::daemon::common;
namespace key_management = score::crypto::daemon::key_management;
namespace detail = score::crypto::daemon::provider::openssl::detail;
using score::crypto::daemon::provider::openssl::OpenSslKeyHandler;

using Bytes = std::vector<std::uint8_t>;

constexpr common::ProviderId kProviderId = 3U;
constexpr common::ProviderId kOtherProviderId = 4U;

score::crypto::AlgorithmDescriptor Row(std::string_view name)
{
    const auto row = score::crypto::GetAlgorithmDescriptor(name);
    EXPECT_TRUE(row.has_value()) << name;
    return row.value_or(score::crypto::AlgorithmDescriptor{});
}

key_management::ProviderKeyHandle Handle(common::ProviderId provider_id)
{
    key_management::ProviderKeyHandle handle;
    handle.provider_id = provider_id;
    return handle;
}

/// A key handler of another provider.
/// BoundSymmetricKey must not downcast it.
class ForeignKeyHandler final : public key_management::IKeyHandler
{
  public:
    const key_management::ProviderKeyHandle& GetHandle() const noexcept override
    {
        return handle_;
    }

    common::ProviderId GetProviderId() const noexcept override
    {
        return kOtherProviderId;
    }

    score::crypto::Expected<std::monostate, common::DaemonErrorCode> Release() override
    {
        return std::monostate{};
    }

    score::crypto::Expected<key_management::SecureKeyBytes, common::DaemonErrorCode> Export() const override
    {
        return score::crypto::make_unexpected(common::DaemonErrorCode::kKeyNotExportable);
    }

  private:
    key_management::ProviderKeyHandle handle_{Handle(kOtherProviderId)};
};

common::InitializationParams Params(const key_management::IKeyHandler* key)
{
    common::InitializationParams params;
    params.provider_id = kProviderId;
    params.bound_key_handler = key;
    return params;
}

TEST(BoundSymmetricKeyTest, MatchingKeyYieldsItsBytes)
{
    const Bytes material(32U, 0x11U);
    const OpenSslKeyHandler key{material, Handle(kProviderId)};

    const auto bytes = detail::BoundSymmetricKey(Params(&key), Row("AES-256-GCM"));

    ASSERT_TRUE(bytes.has_value());
    EXPECT_EQ(Bytes(bytes.value().begin(), bytes.value().end()), material);
}

TEST(BoundSymmetricKeyTest, MissingKeyIsInvalidArgument)
{
    const auto bytes = detail::BoundSymmetricKey(Params(nullptr), Row("AES-256-GCM"));

    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error(), common::DaemonErrorCode::kInvalidArgument);
}

TEST(BoundSymmetricKeyTest, KeyOfAnotherProviderIsInvalidArgument)
{
    const ForeignKeyHandler key;

    const auto bytes = detail::BoundSymmetricKey(Params(&key), Row("AES-256-GCM"));

    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error(), common::DaemonErrorCode::kInvalidArgument);
}

TEST(BoundSymmetricKeyTest, KeyWithoutMaterialIsInvalidArgument)
{
    const OpenSslKeyHandler key{Bytes{}, Handle(kProviderId)};

    const auto bytes = detail::BoundSymmetricKey(Params(&key), Row("AES-128-GCM"));

    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error(), common::DaemonErrorCode::kInvalidArgument);
}

TEST(BoundSymmetricKeyTest, ReleasedKeyIsInvalidArgument)
{
    OpenSslKeyHandler key{Bytes(16U, 0x11U), Handle(kProviderId)};
    ASSERT_TRUE(key.Release().has_value());

    const auto bytes = detail::BoundSymmetricKey(Params(&key), Row("AES-128-GCM"));

    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error(), common::DaemonErrorCode::kInvalidArgument);
}

/// A short key would be over-read by OpenSSL, which takes the length from the algorithm.
TEST(BoundSymmetricKeyTest, ShorterKeyIsIncompatible)
{
    const OpenSslKeyHandler key{Bytes(16U, 0x11U), Handle(kProviderId)};

    const auto bytes = detail::BoundSymmetricKey(Params(&key), Row("AES-256-GCM"));

    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error(), common::DaemonErrorCode::kIncompatibleKeyType);
}

TEST(BoundSymmetricKeyTest, KeyOneByteLongerIsIncompatible)
{
    const OpenSslKeyHandler key{Bytes(33U, 0x11U), Handle(kProviderId)};

    const auto bytes = detail::BoundSymmetricKey(Params(&key), Row("AES-256-GCM"));

    ASSERT_FALSE(bytes.has_value());
    EXPECT_EQ(bytes.error(), common::DaemonErrorCode::kIncompatibleKeyType);
}

TEST(BoundSymmetricKeyTest, KeyLengthFollowsTheOperationRow)
{
    const OpenSslKeyHandler key{Bytes(24U, 0x11U), Handle(kProviderId)};

    EXPECT_TRUE(detail::BoundSymmetricKey(Params(&key), Row("AES-192-GCM")).has_value());
    EXPECT_TRUE(detail::BoundSymmetricKey(Params(&key), Row("AES-192-CBC")).has_value());
    EXPECT_FALSE(detail::BoundSymmetricKey(Params(&key), Row("AES-128-CBC")).has_value());
}

}  // namespace
