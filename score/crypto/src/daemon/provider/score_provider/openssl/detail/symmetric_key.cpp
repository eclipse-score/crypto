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

#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/symmetric_key.hpp"

#include "score/crypto/src/daemon/common/algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_handler.hpp"

#include "score/mw/log/logging.h"

#include <cstddef>
#include <string_view>

namespace score::crypto::daemon::provider::openssl::detail
{

namespace
{
constexpr std::string_view kLogPrefix = "[OPENSSL_SYMMETRIC_KEY]";
}  // namespace

using ::score::crypto::daemon::common::DaemonErrorCode;

::score::crypto::Expected<score::cpp::span<const std::uint8_t>, DaemonErrorCode> BoundSymmetricKey(
    const ::score::crypto::daemon::common::InitializationParams& init_params,
    const ::score::crypto::AlgorithmDescriptor& algorithm) noexcept
{
    if (init_params.bound_key_handler == nullptr)
    {
        score::mw::log::LogError() << kLogPrefix << "context requires a bound key";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    // The provider id proves the handler is an OpenSslKeyHandler without RTTI.
    if (init_params.bound_key_handler->GetProviderId() != init_params.provider_id)
    {
        score::mw::log::LogError() << kLogPrefix << "bound key is not an OpenSSL key handler"
                                   << " (key provider_id=" << init_params.bound_key_handler->GetProviderId()
                                   << ", expected=" << init_params.provider_id << ")";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-static-cast-downcast) - provider id verified above
    const auto* const openssl_key = static_cast<const OpenSslKeyHandler*>(init_params.bound_key_handler);
    std::size_t key_len{0U};
    const std::uint8_t* const key_bytes = openssl_key->GetRawKeyBytes(key_len);
    if ((key_bytes == nullptr) || (key_len == 0U))
    {
        score::mw::log::LogError() << kLogPrefix << "bound key has no raw key material";
        return ::score::crypto::make_unexpected(DaemonErrorCode::kInvalidArgument);
    }

    // OpenSSL takes the key length from the algorithm, so a short key would be over-read.
    const std::size_t expected_key_size = ::score::crypto::daemon::common::LookupKeySize(algorithm).value_or(0U);
    if (key_len != expected_key_size)
    {
        score::mw::log::LogError() << kLogPrefix << "key length" << key_len << "does not match algorithm requirement"
                                   << expected_key_size;
        return ::score::crypto::make_unexpected(DaemonErrorCode::kIncompatibleKeyType);
    }

    return score::cpp::span<const std::uint8_t>{key_bytes, key_len};
}

}  // namespace score::crypto::daemon::provider::openssl::detail
