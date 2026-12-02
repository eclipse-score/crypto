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

#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_symmetric_key.hpp"

#include "score/crypto/src/daemon/common/algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_cleanse_guard.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_key_handle.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_handler.hpp"

#include <openssl/rand.h>  // RAND_bytes

#include <cstdint>
#include <vector>

namespace score::crypto::daemon::provider::openssl
{

bool IsSymmetricKeySupported(const ::score::crypto::AlgorithmDescriptor& algorithm) noexcept
{
    // Raw shared secrets are produced by agreement, not random generation or import.
    if (algorithm.id == ::score::crypto::Algorithm::kSharedSecret)
    {
        return false;
    }
    return (algorithm.key_type == ::score::crypto::KeyType::kAes) ||
           (algorithm.key_type == ::score::crypto::KeyType::kSecret);
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
GenerateSymmetricKey(common::ProviderId provider_id, const key_management::KeyGenerationRequest& request)
{
    const auto key_size = ::score::crypto::daemon::common::LookupKeySize(request.algorithm);
    if (!key_size.has_value() || (*key_size == 0U))
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kInvalidArgument);
    }

    std::vector<std::uint8_t> key_bytes(*key_size);
    const detail::CleanseGuard cleanse{key_bytes};

    if (RAND_bytes(key_bytes.data(), static_cast<int>(*key_size)) != 1)
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kOperationFailed);
    }

    const auto handle = detail::MakeKeyHandle(provider_id, request.algorithm, request.permissions, key_bytes);

    return std::make_shared<OpenSslKeyHandler>(std::move(key_bytes), handle);
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
ImportSymmetricKey(common::ProviderId provider_id, const key_management::KeyImportRequest& request)
{
    std::vector<std::uint8_t> key_bytes(request.key_data, request.key_data + request.key_data_size);
    const detail::CleanseGuard cleanse{key_bytes};

    const auto handle = detail::MakeKeyHandle(provider_id, request.algorithm, request.permissions, key_bytes);

    return std::make_shared<OpenSslKeyHandler>(std::move(key_bytes), handle);
}

}  // namespace score::crypto::daemon::provider::openssl
