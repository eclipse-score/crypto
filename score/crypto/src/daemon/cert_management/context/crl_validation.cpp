/*******************************************************************************
 *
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
 *******************************************************************************
 */

#include "score/crypto/src/daemon/cert_management/context/crl_validation.hpp"

#include "score/mw/log/logging.h"

#include <cstdint>
#include <optional>
#include <string_view>
#include <utility>

namespace score::crypto::daemon::cert_management
{

namespace
{

constexpr std::string_view kLogPrefix{"[CRL_VALIDATION] "};

}  // namespace

score::crypto::Expected<CrlData, common::DaemonErrorCode> ValidateCrlAgainstIssuer(
    provider::cert_management::ICertParser& parser,
    const CertObject& issuer,
    score::crypto::span<const std::uint8_t> crl_bytes,
    score::crypto::FormatType crl_format)
{
    if (crl_format != score::crypto::FormatType::kDer && crl_format != score::crypto::FormatType::kPem)
    {
        score::mw::log::LogError() << kLogPrefix << "CRL format is neither DER nor PEM";
        return score::crypto::make_unexpected(common::DaemonErrorCode::kInvalidArgument);
    }

    CrlData crl;
    crl.bytes.assign(crl_bytes.begin(), crl_bytes.end());
    crl.format = crl_format;

    const auto issuer_bytes = issuer.GetRawBytes();
    auto metadata = parser.ValidateCrl(crl, issuer_bytes.data(), issuer_bytes.size(), issuer.GetFormat());
    if (!metadata.has_value())
    {
        score::mw::log::LogError() << kLogPrefix << "CRL validation failed";
        return score::crypto::make_unexpected(metadata.error());
    }
    crl.metadata = metadata.value();
    return crl;
}

score::crypto::Expected<std::optional<CrlData>, common::DaemonErrorCode> ResolveCrlIssuedBy(
    CertManagementService& service,
    provider::cert_management::ICertParser& parser,
    data_manager::ClientId client_id,
    data_manager::DataNodeId cert_node_id,
    const CertObject& certificate)
{
    const auto resolved = service.ResolveCrlData(client_id, cert_node_id);
    if (!resolved.has_value())
    {
        return score::crypto::make_unexpected(resolved.error());
    }
    if (!resolved.value())
    {
        return std::optional<CrlData>{};
    }

    const auto& source = *resolved.value();
    auto validated =
        ValidateCrlAgainstIssuer(parser,
                                 certificate,
                                 score::crypto::span<const std::uint8_t>{source.bytes.data(), source.bytes.size()},
                                 source.format);
    if (validated.has_value())
    {
        return std::optional<CrlData>{std::move(validated.value())};
    }
    // A failure to perform the check, as opposed to a mismatch, is reported.
    if (validated.error() == common::DaemonErrorCode::kInternalError)
    {
        return score::crypto::make_unexpected(validated.error());
    }
    score::mw::log::LogInfo() << kLogPrefix << "The certificate's CRL was not issued by it and is treated as absent";
    return std::optional<CrlData>{};
}

}  // namespace score::crypto::daemon::cert_management
