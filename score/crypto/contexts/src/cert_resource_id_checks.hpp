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

#ifndef SCORE_CRYPTO_CONTEXTS_SRC_CERT_RESOURCE_ID_CHECKS_HPP
#define SCORE_CRYPTO_CONTEXTS_SRC_CERT_RESOURCE_ID_CHECKS_HPP

#include "score/crypto/types/common.hpp"

namespace score
{

namespace crypto
{

constexpr bool IsCertSlotId(const CryptoResourceId& id) noexcept
{
    return id.type == ResourceType::kCertSlot;
}

/// True for a certificate source: a certificate, or a certificate slot whose stored certificate is used.
constexpr bool IsCertificateSourceId(const CryptoResourceId& id) noexcept
{
    return (id.type == ResourceType::kCertificate) || IsCertSlotId(id);
}

constexpr bool IsTrustStoreId(const CryptoResourceId& id) noexcept
{
    return id.type == ResourceType::kCertificateTrustStore;
}

}  // namespace crypto

}  // namespace score

#endif  // SCORE_CRYPTO_CONTEXTS_SRC_CERT_RESOURCE_ID_CHECKS_HPP
