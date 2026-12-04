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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_DETAIL_OPENSSL_DISTINGUISHED_NAME_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_DETAIL_OPENSSL_DISTINGUISHED_NAME_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/types/distinguished_name.hpp"

#include <openssl/x509.h>

namespace score::crypto::daemon::provider::openssl::detail
{

/// @brief Copies a borrowed X.509 name into an owning, provider-neutral value.
/// @note Preserves encountered RDN/entry order and numeric OIDs. Every attribute retains its ASN.1 value DER,
/// re-encoded from the decoded value (BER forms accepted by OpenSSL are normalized to DER);
/// unsupported or unconvertible text leaves utf8_value absent. No DN string representation is parsed.
/// @return The name, or kCertificateParsingFailed for invalid input or failed OID/DER extraction.
score::crypto::Expected<score::crypto::DistinguishedName, common::DaemonErrorCode> ExtractDistinguishedName(
    const X509_NAME* name);

}  // namespace score::crypto::daemon::provider::openssl::detail

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_DETAIL_OPENSSL_DISTINGUISHED_NAME_HPP
