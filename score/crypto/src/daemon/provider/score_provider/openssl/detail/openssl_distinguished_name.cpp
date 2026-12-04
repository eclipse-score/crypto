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

#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/openssl_distinguished_name.hpp"

#include <openssl/asn1.h>
#include <openssl/crypto.h>
#include <openssl/err.h>
#include <openssl/objects.h>

#include <cstddef>
#include <limits>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace score::crypto::daemon::provider::openssl::detail
{
namespace
{

using Error = common::DaemonErrorCode;

struct OpenSslBufferDeleter
{
    void operator()(unsigned char* buffer) const noexcept
    {
        OPENSSL_free(buffer);
    }
};

score::crypto::Expected<score::crypto::DistinguishedNameAttribute, Error> ExtractAttribute(X509_NAME_ENTRY* entry)
{
    if (entry == nullptr)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }
    const ASN1_OBJECT* object = X509_NAME_ENTRY_get_object(entry);
    const ASN1_STRING* value = X509_NAME_ENTRY_get_data(entry);
    if (object == nullptr || value == nullptr)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }
    const int value_length = ASN1_STRING_length(value);
    if (value_length < 0 || (value_length > 0 && ASN1_STRING_get0_data(value) == nullptr))
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }

    const int oid_length = OBJ_obj2txt(nullptr, 0, object, 1);
    if (oid_length <= 0 || oid_length == std::numeric_limits<int>::max())
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }
    std::vector<char> oid_buffer(static_cast<std::size_t>(oid_length) + 1U);
    if (OBJ_obj2txt(oid_buffer.data(), oid_length + 1, object, 1) != oid_length)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }

    // X509_NAME_ENTRY values are ASN1_STRINGs. Boolean/object tags do not use that representation in ASN1_TYPE.
    const int tag = ASN1_STRING_type(value);
    if (tag < 0 || tag == V_ASN1_BOOLEAN || tag == V_ASN1_OBJECT)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }
    std::unique_ptr<ASN1_TYPE, decltype(&ASN1_TYPE_free)> encoded_value{ASN1_TYPE_new(), &ASN1_TYPE_free};
    if (!encoded_value || ASN1_TYPE_set1(encoded_value.get(), tag, value) != 1)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }
    const int der_length = i2d_ASN1_TYPE(encoded_value.get(), nullptr);
    if (der_length <= 0)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }

    score::crypto::DistinguishedNameAttribute attribute;
    attribute.oid.assign(oid_buffer.data(), static_cast<std::size_t>(oid_length));
    attribute.der_value.resize(static_cast<std::size_t>(der_length));
    unsigned char* der_cursor = attribute.der_value.data();
    if (i2d_ASN1_TYPE(encoded_value.get(), &der_cursor) != der_length ||
        der_cursor != attribute.der_value.data() + attribute.der_value.size())
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }

    unsigned char* raw_utf8 = nullptr;
    const int utf8_length = ASN1_STRING_to_UTF8(&raw_utf8, value);
    const std::unique_ptr<unsigned char, OpenSslBufferDeleter> utf8{raw_utf8};
    if (utf8_length >= 0 && (utf8_length == 0 || utf8 != nullptr))
    {
        attribute.utf8_value = utf8_length == 0 ? std::string{}
                                                : std::string{reinterpret_cast<const char*>(utf8.get()),
                                                              static_cast<std::size_t>(utf8_length)};
    }
    else
    {
        // Optional text conversion must not leave an error that a later PEM bundle read mistakes for a parse failure.
        ERR_clear_error();
    }
    return attribute;
}

}  // namespace

score::crypto::Expected<score::crypto::DistinguishedName, common::DaemonErrorCode> ExtractDistinguishedName(
    const X509_NAME* name)
{
    if (name == nullptr)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }
    const int count = X509_NAME_entry_count(name);
    if (count < 0)
    {
        return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
    }

    score::crypto::DistinguishedName result;
    int previous_set = -1;
    for (int index = 0; index < count; ++index)
    {
        X509_NAME_ENTRY* entry = X509_NAME_get_entry(name, index);
        if (entry == nullptr)
        {
            return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
        }
        const int set = X509_NAME_ENTRY_set(entry);
        if (set < 0)
        {
            return score::crypto::make_unexpected(Error::kCertificateParsingFailed);
        }
        auto attribute = ExtractAttribute(entry);
        if (!attribute)
        {
            return score::crypto::make_unexpected(attribute.error());
        }
        if (result.rdns.empty() || set != previous_set)
        {
            result.rdns.emplace_back();
        }
        result.rdns.back().push_back(std::move(attribute.value()));
        previous_set = set;
    }
    return result;
}

}  // namespace score::crypto::daemon::provider::openssl::detail
