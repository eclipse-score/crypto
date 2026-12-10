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

#ifndef SCORE_CRYPTO_TYPES_DISTINGUISHED_NAME_HPP
#define SCORE_CRYPTO_TYPES_DISTINGUISHED_NAME_HPP

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace score::crypto
{

/// @brief Well-known distinguished-name attribute OIDs; other OIDs are equally supported.
namespace distinguished_name_oids
{
inline constexpr std::string_view kCommonName = "2.5.4.3";
inline constexpr std::string_view kOrganization = "2.5.4.10";
inline constexpr std::string_view kOrganizationalUnit = "2.5.4.11";
inline constexpr std::string_view kCountry = "2.5.4.6";
inline constexpr std::string_view kStateOrProvince = "2.5.4.8";
inline constexpr std::string_view kLocality = "2.5.4.7";
/// DN serialNumber, NOT the certificate serial returned by ICertificateObject::GetSerialNumber().
inline constexpr std::string_view kSerialNumber = "2.5.4.5";
inline constexpr std::string_view kInitials = "2.5.4.43";
inline constexpr std::string_view kGivenName = "2.5.4.42";
inline constexpr std::string_view kTitle = "2.5.4.12";
}  // namespace distinguished_name_oids

/// @brief One AttributeTypeAndValue, independent of any cryptographic provider.
struct DistinguishedNameAttribute
{
    std::string oid;                        ///< Dotted-decimal attribute OID, including unrecognized OIDs.
    std::optional<std::string> utf8_value;  ///< Converted text; absent for unsupported/non-string encodings.
    /// DER of the ASN.1 value, including its tag and length.
    /// @note Canonical DER re-encoding of the decoded value. It matches the certificate bytes for DER-conformant
    /// certificates; values encoded with BER forms (e.g. long-form lengths, constructed strings) are normalized,
    /// so it is not guaranteed to be a byte-identical slice of the original certificate.
    std::vector<std::uint8_t> der_value;

    bool operator==(const DistinguishedNameAttribute& other) const noexcept
    {
        return oid == other.oid && utf8_value == other.utf8_value && der_value == other.der_value;
    }

    bool operator!=(const DistinguishedNameAttribute& other) const noexcept
    {
        return !(*this == other);
    }
};

/// @brief Attributes belonging to one RDN, in their encoded certificate order.
/// @note ASN.1 defines an RDN as a SET; this container preserves the encountered order, not a ranking.
using RelativeDistinguishedName = std::vector<DistinguishedNameAttribute>;

/// @brief Ordered X.500 name value, reusable independently of certificates and providers.
///
/// RDNs and attributes are never sorted or collapsed. Text conversion does not replace the DER value.
/// The aggregate storage permits future subject construction; constructing/signing a CSR is a separate operation.
/// Lookup results borrow from this value and are invalidated by its destruction or modification.
struct DistinguishedName
{
    std::vector<RelativeDistinguishedName> rdns;  ///< RDN sequence in encoded certificate order.

    /// @brief Returns every matching attribute in RDN/attribute order; an absent OID returns an empty vector.
    std::vector<std::reference_wrapper<const DistinguishedNameAttribute>> GetValues(std::string_view oid) const
    {
        std::vector<std::reference_wrapper<const DistinguishedNameAttribute>> values;
        for (const auto& rdn : rdns)
        {
            for (const auto& attribute : rdn)
            {
                if (attribute.oid == oid)
                {
                    values.emplace_back(std::cref(attribute));
                }
            }
        }
        return values;
    }

    /// @brief Returns the first matching attribute, or nullptr when absent. No parsing or allocation occurs.
    const DistinguishedNameAttribute* GetFirstValue(std::string_view oid) const noexcept
    {
        for (const auto& rdn : rdns)
        {
            for (const auto& attribute : rdn)
            {
                if (attribute.oid == oid)
                {
                    return &attribute;
                }
            }
        }
        return nullptr;
    }

    bool operator==(const DistinguishedName& other) const noexcept
    {
        return rdns == other.rdns;
    }

    bool operator!=(const DistinguishedName& other) const noexcept
    {
        return !(*this == other);
    }
};

}  // namespace score::crypto

#endif  // SCORE_CRYPTO_TYPES_DISTINGUISHED_NAME_HPP
