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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_DETAIL_OPENSSL_ERROR_LOG_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_DETAIL_OPENSSL_ERROR_LOG_HPP

#include <openssl/err.h>  // ERR_get_error, ERR_error_string_n

#include "score/mw/log/logging.h"

#include <array>
#include <cstddef>
#include <string_view>

namespace score::crypto::daemon::provider::openssl::detail
{

/// Logs @p operation as failed and drains the calling thread's OpenSSL error queue.
///
/// Only the error strings are logged, never key material or extended error
/// data. Draining keeps a stale entry from being attributed to a later call.
/// At most kMaxLoggedOpenSslErrors entries are logged; the rest are counted so
/// that a deep queue cannot flood the log.
inline void LogOpenSslErrors(std::string_view prefix, std::string_view operation)
{
    constexpr std::size_t kErrorBufferSize = 256U;
    constexpr std::size_t kMaxLoggedOpenSslErrors = 4U;
    std::size_t error_count{0U};
    for (auto error = ERR_get_error(); error != 0UL; error = ERR_get_error())
    {
        if (error_count < kMaxLoggedOpenSslErrors)
        {
            std::array<char, kErrorBufferSize> message{};
            ERR_error_string_n(error, message.data(), message.size());
            score::mw::log::LogError() << prefix << operation << ": " << std::string_view{message.data()};
        }
        ++error_count;
    }
    if (error_count == 0U)
    {
        score::mw::log::LogError() << prefix << operation << ": failed without an OpenSSL error entry";
    }
    else if (error_count > kMaxLoggedOpenSslErrors)
    {
        score::mw::log::LogError() << prefix << operation << ": " << (error_count - kMaxLoggedOpenSslErrors)
                                   << " more OpenSSL error entries suppressed";
    }
}

}  // namespace score::crypto::daemon::provider::openssl::detail

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_DETAIL_OPENSSL_ERROR_LOG_HPP
