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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_DETAIL_SYMMETRIC_KEY_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_DETAIL_SYMMETRIC_KEY_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"

#include "score/span.hpp"

#include <cstdint>

namespace score::crypto::daemon::provider::openssl::detail
{

/// @brief The raw bytes of the AES key bound to a cipher or AEAD context.
///
/// @param init_params Context parameters carrying the bound key and the context's provider id
/// @param algorithm   Operation row whose key length the key must have
/// @return The key bytes, owned by the bound key handler and valid while it is.
///         kInvalidArgument when no key is bound, it comes from another provider, or it holds no raw bytes.
///         kIncompatibleKeyType when its length differs from the algorithm's key length.
[[nodiscard]] ::score::crypto::Expected<score::cpp::span<const std::uint8_t>,
                                        ::score::crypto::daemon::common::DaemonErrorCode>
BoundSymmetricKey(const ::score::crypto::daemon::common::InitializationParams& init_params,
                  const ::score::crypto::AlgorithmDescriptor& algorithm) noexcept;

}  // namespace score::crypto::daemon::provider::openssl::detail

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_DETAIL_SYMMETRIC_KEY_HPP
