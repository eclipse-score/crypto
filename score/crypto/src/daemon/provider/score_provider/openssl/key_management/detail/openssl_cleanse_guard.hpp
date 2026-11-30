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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_DETAIL_OPENSSL_CLEANSE_GUARD_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_DETAIL_OPENSSL_CLEANSE_GUARD_HPP

#include <openssl/crypto.h>  // OPENSSL_cleanse

#include <cstdint>
#include <vector>

namespace score::crypto::daemon::provider::openssl::detail
{

/// Wipes a secret buffer when the enclosing scope exits, on every path.
///
/// Once the buffer has been moved into an OpenSslKeyHandler it is empty and
/// the wipe does nothing; the handler then owns and cleanses the allocation.
class CleanseGuard final
{
  public:
    explicit CleanseGuard(std::vector<std::uint8_t>& bytes) noexcept : m_bytes{bytes} {}
    ~CleanseGuard()
    {
        OPENSSL_cleanse(m_bytes.data(), m_bytes.size());
    }

    CleanseGuard(const CleanseGuard&) = delete;
    CleanseGuard& operator=(const CleanseGuard&) = delete;
    CleanseGuard(CleanseGuard&&) = delete;
    CleanseGuard& operator=(CleanseGuard&&) = delete;

  private:
    std::vector<std::uint8_t>& m_bytes;
};

}  // namespace score::crypto::daemon::provider::openssl::detail

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_DETAIL_OPENSSL_CLEANSE_GUARD_HPP
