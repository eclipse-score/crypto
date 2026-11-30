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

#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_ec_key_pair.hpp"

#include "score/crypto/src/daemon/common/algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/openssl_algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_asymmetric_key.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_error_log.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_key_handle.hpp"

#include <openssl/core_names.h>  // OSSL_PKEY_PARAM_GROUP_NAME, OSSL_PKEY_PARAM_PUB_KEY, OSSL_PKEY_PARAM_EC_ENCODING
#include <openssl/err.h>         // ERR_clear_error
#include <openssl/evp.h>         // EVP_PKEY_CTX_set_params, EVP_PKEY_fromdata, EVP_PKEY_get_group_name
#include <openssl/params.h>      // OSSL_PARAM
#include <openssl/x509.h>        // d2i_PUBKEY

#include "score/mw/log/logging.h"

#include <array>
#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <string_view>

namespace score::crypto::daemon::provider::openssl
{

namespace
{
constexpr std::string_view kLogPrefix = "[OPENSSL_EC_KEY_PAIR] ";

/// The OpenSSL group name and field size of the curve of an ECC row.
struct EcGroup
{
    std::string_view openssl_group_name;
    std::size_t field_size;
};

/// Holds every OpenSSL group name with its terminating NUL; a longer name reads as a mismatch.
constexpr std::size_t kGroupNameBufferSize = 64U;

/// Holds "named_curve" or "explicit" with its terminating NUL; a longer value reads as a mismatch.
constexpr std::size_t kEncodingBufferSize = 32U;

/// The group of any ECC row on a supported curve, including key agreement rows.
std::optional<EcGroup> CurveGroup(const ::score::crypto::AlgorithmDescriptor& algorithm) noexcept
{
    if (algorithm.key_type != ::score::crypto::KeyType::kEcc)
    {
        return std::nullopt;
    }
    const char* const group_name = detail::ToOpenSslGroupName(algorithm.curve);
    if (group_name == nullptr)
    {
        return std::nullopt;
    }
    return EcGroup{std::string_view{group_name}, ::score::crypto::daemon::common::EcFieldSize(algorithm)};
}

::score::crypto::Expected<EcGroup, ::score::crypto::daemon::common::DaemonErrorCode> LookupEcGroup(
    const ::score::crypto::AlgorithmDescriptor& algorithm)
{
    const auto group = CurveGroup(algorithm);
    if (!IsEcKeySupported(algorithm) || !group.has_value())
    {
        score::mw::log::LogError() << kLogPrefix << "no supported curve for algorithm '" << algorithm.name << "'";
        return ::score::crypto::make_unexpected(
            ::score::crypto::daemon::common::DaemonErrorCode::kUnsupportedAlgorithm);
    }
    return *group;
}

/// SEC1 tags of an uncompressed and a compressed EC point; hybrid points (0x06/0x07) are refused.
constexpr std::uint8_t kUncompressedPointTag = 0x04U;
constexpr std::uint8_t kCompressedEvenPointTag = 0x02U;
constexpr std::uint8_t kCompressedOddPointTag = 0x03U;

/// Builds an EC public key on @p group_name from the SEC1 point @p point.
///
/// @return The key, or null when OpenSSL rejects the point or it does not lie on the curve.
EvpPkeyPtr BuildEcPublicKeyFromRawPoint(std::string_view group_name,
                                        const std::uint8_t* point,
                                        std::size_t point_len) noexcept
{
    const detail::EvpPkeyCtxPtr ctx{EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr)};
    if (!ctx || (EVP_PKEY_fromdata_init(ctx.get()) != 1))
    {
        return EvpPkeyPtr{};
    }

    // OSSL_PARAM takes non-const pointers, but only reads the inputs here.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    char* group = const_cast<char*>(group_name.data());
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    void* pub = const_cast<std::uint8_t*>(point);
    OSSL_PARAM params[] = {
        OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group, group_name.size()),
        OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY, pub, point_len),
        OSSL_PARAM_construct_end(),
    };

    EVP_PKEY* pkey = nullptr;
    const bool built = EVP_PKEY_fromdata(ctx.get(), &pkey, EVP_PKEY_PUBLIC_KEY, params) == 1;
    EvpPkeyPtr owned_pkey{pkey};
    if (!built || !owned_pkey)
    {
        return EvpPkeyPtr{};
    }

    // Do not rely on the decoder alone to prove the point lies on the curve;
    // an off-curve point opens an invalid-curve attack.
    const detail::EvpPkeyCtxPtr check_ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, owned_pkey.get(), nullptr)};
    if (!check_ctx || (EVP_PKEY_public_check(check_ctx.get()) != 1))
    {
        return EvpPkeyPtr{};
    }
    return owned_pkey;
}

/// Decodes a SEC1 uncompressed (0x04||X||Y) or compressed (0x02/0x03||X) point on @p group.
///
/// The length must match the tag exactly, so truncated, padded and hybrid
/// encodings fail before OpenSSL sees them. Decompression rejects an X that
/// is not below the field prime or has no square root on the curve.
/// @return The validated public key, or kInvalidFormat (also for a null or empty @p point).
::score::crypto::Expected<EvpPkeyPtr, ::score::crypto::daemon::common::DaemonErrorCode>
ParseRawEcPoint(const EcGroup& group, const std::uint8_t* point, std::size_t point_len, std::string_view operation)
{
    if ((point == nullptr) || (point_len == 0U))
    {
        score::mw::log::LogError() << kLogPrefix << operation << ": empty point";
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kInvalidFormat);
    }
    const std::size_t uncompressed_len = 1U + (2U * group.field_size);
    const std::size_t compressed_len = 1U + group.field_size;
    const std::uint8_t tag = point[0];
    const bool uncompressed = (tag == kUncompressedPointTag) && (point_len == uncompressed_len);
    const bool compressed =
        ((tag == kCompressedEvenPointTag) || (tag == kCompressedOddPointTag)) && (point_len == compressed_len);
    if (!uncompressed && !compressed)
    {
        score::mw::log::LogError() << kLogPrefix << operation << ": expected a " << uncompressed_len
                                   << "-byte uncompressed (0x04) or " << compressed_len
                                   << "-byte compressed (0x02/0x03) " << std::string{group.openssl_group_name}
                                   << " point, got " << point_len << " bytes with lead byte 0x"
                                   << score::mw::log::LogHex8{tag};
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kInvalidFormat);
    }

    ERR_clear_error();
    EvpPkeyPtr pkey = BuildEcPublicKeyFromRawPoint(group.openssl_group_name, point, point_len);
    if (!pkey)
    {
        detail::LogOpenSslErrors(kLogPrefix, operation);
        score::mw::log::LogError() << kLogPrefix << operation << ": point is not a valid public key on curve "
                                   << std::string{group.openssl_group_name};
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kInvalidFormat);
    }
    return pkey;
}

/// Whether @p pkey carries its curve as a named-curve OID rather than explicit parameters.
bool HasNamedCurveEncoding(const EVP_PKEY* pkey) noexcept
{
    std::array<char, kEncodingBufferSize> encoding{};
    std::size_t encoding_size = 0U;
    const bool encoding_read =
        (EVP_PKEY_get_utf8_string_param(
             pkey, OSSL_PKEY_PARAM_EC_ENCODING, encoding.data(), encoding.size(), &encoding_size) == 1) &&
        (encoding_size < encoding.size());
    return encoding_read &&
           (std::string_view{encoding.data(), encoding_size} == std::string_view{OSSL_PKEY_EC_ENCODING_GROUP});
}

/// Decodes exactly one DER SubjectPublicKeyInfo of an EC key on the named curve @p group.
::score::crypto::Expected<EvpPkeyPtr, ::score::crypto::daemon::common::DaemonErrorCode> ParseDerEcPublicKey(
    const EcGroup& group,
    const ::score::crypto::AlgorithmDescriptor& curve_row,
    const std::uint8_t* data,
    std::size_t size)
{
    using Error = ::score::crypto::daemon::common::DaemonErrorCode;

    if (size > static_cast<std::size_t>(std::numeric_limits<long>::max()))
    {
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: DER public key is too large";
        return ::score::crypto::make_unexpected(Error::kInvalidArgument);
    }

    // Only a public key is accepted; never fall back to a private-key decoder.
    ERR_clear_error();
    const unsigned char* cursor = data;
    EvpPkeyPtr pkey{d2i_PUBKEY(nullptr, &cursor, static_cast<long>(size))};
    if (!pkey)
    {
        detail::LogOpenSslErrors(kLogPrefix, "ParseEcPublicKey: d2i_PUBKEY");
        return ::score::crypto::make_unexpected(Error::kInvalidFormat);
    }
    if (cursor != data + size)
    {
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: DER public key contains trailing data";
        return ::score::crypto::make_unexpected(Error::kInvalidFormat);
    }
    if (EVP_PKEY_is_a(pkey.get(), "EC") != 1)
    {
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: DER public key is not an EC key";
        return ::score::crypto::make_unexpected(Error::kIncompatibleKeyType);
    }
    // Explicit curve parameters may describe a weak or crafted curve even when
    // OpenSSL matches them to a known group name; accept named curves only.
    if (!HasNamedCurveEncoding(pkey.get()))
    {
        ERR_clear_error();
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: DER public key uses explicit curve parameters";
        return ::score::crypto::make_unexpected(Error::kInvalidFormat);
    }
    if (!IsEcKeyOnCurve(pkey.get(), curve_row))
    {
        ERR_clear_error();
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: DER public key is not on curve "
                                   << std::string{group.openssl_group_name};
        return ::score::crypto::make_unexpected(Error::kIncompatibleKeyType);
    }

    ERR_clear_error();
    const detail::EvpPkeyCtxPtr check_ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, pkey.get(), nullptr)};
    if (!check_ctx)
    {
        detail::LogOpenSslErrors(kLogPrefix, "ParseEcPublicKey: EVP_PKEY_CTX_new_from_pkey");
        return ::score::crypto::make_unexpected(Error::kAllocationFailed);
    }
    if ((EVP_PKEY_param_check(check_ctx.get()) != 1) || (EVP_PKEY_public_check(check_ctx.get()) != 1))
    {
        detail::LogOpenSslErrors(kLogPrefix, "ParseEcPublicKey: public key validation");
        return ::score::crypto::make_unexpected(Error::kInvalidFormat);
    }
    return pkey;
}

/// Imports the SEC1 point of a public key on the curve of @p group.
::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
ImportRawEcPublicKey(common::ProviderId provider_id,
                     const key_management::KeyImportRequest& request,
                     const EcGroup& group)
{
    auto parsed = ParseRawEcPoint(group, request.key_data, request.key_data_size, "ImportRawEcPublicKey");
    if (!parsed.has_value())
    {
        return ::score::crypto::make_unexpected(parsed.error());
    }
    EvpPkeyPtr owned_pkey = std::move(parsed.value());

    // No private scalar arrives, so only the public half carries the slot's grant.
    auto handle = detail::MakeKeyHandle(provider_id,
                                        request.algorithm,
                                        score::crypto::KeyOperationPermission::kNone,
                                        group.field_size,
                                        owned_pkey.get());
    handle.public_key_permissions = request.permissions;

    return std::make_shared<OpenSslKeyHandler>(std::move(owned_pkey), handle);
}

/// Checks a raw export request: the format, the key family, and kExport on the public half.
::score::crypto::Expected<void, ::score::crypto::daemon::common::DaemonErrorCode> CheckRawEcExport(
    const key_management::ProviderKeyHandle& handle,
    score::crypto::FormatType format)
{
    if (format != score::crypto::FormatType::kRaw)
    {
        return ::score::crypto::make_unexpected(
            ::score::crypto::daemon::common::DaemonErrorCode::kUnsupportedOperation);
    }

    if (!handle.is_asymmetric || !IsEcKeySupported(handle.algorithm))
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kIncompatibleKeyType);
    }

    // An unset public-half grant is unrestricted.
    const auto public_permissions = handle.public_key_permissions.value_or(score::crypto::KeyOperationPermission::kAll);
    if (!score::crypto::HasPermission(public_permissions, score::crypto::KeyOperationPermission::kExport))
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kKeyNotExportable);
    }
    return {};
}

/// Duplicates the EVP_PKEY of @p handle with its point format set to uncompressed.
///
/// A key decoded from a compressed encoding keeps that format, so reading its
/// point directly would yield the compressed form.
::score::crypto::Expected<EvpPkeyPtr, ::score::crypto::daemon::common::DaemonErrorCode> PrepareUncompressedEcExport(
    const key_management::ProviderKeyHandle& handle)
{
    if (handle.opaque_id == 0U)
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kInvalidArgument);
    }
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-reinterpret-cast,performance-no-int-to-ptr)
    const auto* pkey = reinterpret_cast<const EVP_PKEY*>(static_cast<std::uintptr_t>(handle.opaque_id));

    EvpPkeyPtr export_pkey{EVP_PKEY_dup(const_cast<EVP_PKEY*>(pkey))};  // NOLINT(cppcoreguidelines-pro-type-const-cast)
    if (!export_pkey)
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kAllocationFailed);
    }

    constexpr std::string_view kUncompressedFormat = "uncompressed";
    // OSSL_PARAM takes a non-const char*, but only reads the format name.
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
    char* point_format = const_cast<char*>(kUncompressedFormat.data());
    OSSL_PARAM format_params[] = {
        OSSL_PARAM_construct_utf8_string(
            OSSL_PKEY_PARAM_EC_POINT_CONVERSION_FORMAT, point_format, kUncompressedFormat.size()),
        OSSL_PARAM_construct_end(),
    };
    if (EVP_PKEY_set_params(export_pkey.get(), format_params) != 1)
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kOperationFailed);
    }
    return export_pkey;
}

/// Byte length of the public point of @p pkey.
::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode> PublicPointSize(
    const EVP_PKEY* pkey)
{
    std::size_t point_len = 0U;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0U, &point_len) != 1)
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kOperationFailed);
    }
    return point_len;
}
}  // namespace

bool IsEcKeySupported(const ::score::crypto::AlgorithmDescriptor& algorithm) noexcept
{
    // An agreement row names a scheme, not key material.
    return (algorithm.key_type == ::score::crypto::KeyType::kEcc) &&
           (algorithm.category != ::score::crypto::AlgorithmCategory::kKeyAgreement) &&
           (detail::ToOpenSslGroupName(algorithm.curve) != nullptr);
}

bool IsEcKeyOnCurve(const evp_pkey_st* pkey, const ::score::crypto::AlgorithmDescriptor& algorithm) noexcept
{
    const auto group = CurveGroup(algorithm);
    if ((pkey == nullptr) || !group.has_value() || (EVP_PKEY_is_a(pkey, "EC") != 1))
    {
        return false;
    }
    std::array<char, kGroupNameBufferSize> group_name{};
    std::size_t group_name_size = 0U;
    const bool group_name_read =
        (EVP_PKEY_get_group_name(pkey, group_name.data(), group_name.size(), &group_name_size) == 1) &&
        (group_name_size < group_name.size());
    return group_name_read && (std::string_view{group_name.data(), group_name_size} == group->openssl_group_name);
}

::score::crypto::Expected<EvpPkeyPtr, ::score::crypto::daemon::common::DaemonErrorCode> ParseEcPublicKey(
    const ::score::crypto::AlgorithmDescriptor& curve_row,
    const std::uint8_t* data,
    std::size_t size,
    score::crypto::FormatType format)
{
    using Error = ::score::crypto::daemon::common::DaemonErrorCode;

    if ((data == nullptr) || (size == 0U))
    {
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: empty public key";
        return ::score::crypto::make_unexpected(Error::kInvalidArgument);
    }
    const auto group = CurveGroup(curve_row);
    if (!group.has_value())
    {
        score::mw::log::LogError() << kLogPrefix << "ParseEcPublicKey: no supported curve for algorithm '"
                                   << curve_row.name << "'";
        return ::score::crypto::make_unexpected(Error::kUnsupportedAlgorithm);
    }

    if (format == score::crypto::FormatType::kRaw)
    {
        return ParseRawEcPoint(*group, data, size, "ParseEcPublicKey");
    }
    if (format == score::crypto::FormatType::kDer)
    {
        return ParseDerEcPublicKey(*group, curve_row, data, size);
    }
    score::mw::log::LogError() << kLogPrefix
                               << "ParseEcPublicKey: only raw SEC1 points and DER public keys are supported";
    return ::score::crypto::make_unexpected(Error::kInvalidFormat);
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
GenerateEcKeyPair(common::ProviderId provider_id, const key_management::KeyGenerationRequest& request)
{
    const auto group = LookupEcGroup(request.algorithm);
    if (!group.has_value())
    {
        return ::score::crypto::make_unexpected(group.error());
    }
    const std::string_view openssl_group_name = group->openssl_group_name;

    const detail::KeygenSpec spec{"EC", group->field_size, "GenerateEcKeyPair"};
    return detail::GenerateAsymmetricKey(provider_id, request, spec, [openssl_group_name](EVP_PKEY_CTX* ctx) {
        // OSSL_PARAM takes a non-const char*, but only reads the group name.
        // NOLINTNEXTLINE(cppcoreguidelines-pro-type-const-cast)
        char* group_name = const_cast<char*>(openssl_group_name.data());
        OSSL_PARAM params[] = {
            OSSL_PARAM_construct_utf8_string(OSSL_PKEY_PARAM_GROUP_NAME, group_name, openssl_group_name.size()),
            OSSL_PARAM_construct_end(),
        };
        if (EVP_PKEY_CTX_set_params(ctx, params) != 1)
        {
            score::mw::log::LogError() << kLogPrefix << "GenerateEcKeyPair: failed to select group "
                                       << std::string{openssl_group_name};
            return false;
        }
        return true;
    });
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
ImportEcKey(common::ProviderId provider_id, const key_management::KeyImportRequest& request)
{
    const auto group = LookupEcGroup(request.algorithm);
    if (!group.has_value())
    {
        return ::score::crypto::make_unexpected(group.error());
    }

    if (request.format == score::crypto::FormatType::kRaw)
    {
        return ImportRawEcPublicKey(provider_id, request, *group);
    }

    auto parsed = detail::ParseDerKey(request, EVP_PKEY_EC);
    if (!parsed.has_value())
    {
        return ::score::crypto::make_unexpected(parsed.error());
    }

    if (!IsEcKeyOnCurve(parsed.value().pkey.get(), request.algorithm))
    {
        score::mw::log::LogError() << kLogPrefix << "ImportEcKey: parsed key is on an incompatible curve";
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kIncompatibleKeyType);
    }

    return detail::CreateImportedAsymmetricKey(provider_id, request, std::move(parsed.value()), group->field_size);
}

::score::crypto::Expected<key_management::SecureKeyBytes, ::score::crypto::daemon::common::DaemonErrorCode>
ExportEcPublicKey(const key_management::ProviderKeyHandle& handle, score::crypto::FormatType format)
{
    const auto checked = CheckRawEcExport(handle, format);
    if (!checked.has_value())
    {
        return ::score::crypto::make_unexpected(checked.error());
    }

    const auto export_pkey = PrepareUncompressedEcExport(handle);
    if (!export_pkey.has_value())
    {
        return ::score::crypto::make_unexpected(export_pkey.error());
    }

    auto point_len = PublicPointSize(export_pkey.value().get());
    if (!point_len.has_value())
    {
        return ::score::crypto::make_unexpected(point_len.error());
    }

    key_management::SecureKeyBytes out{*point_len};
    std::size_t written = 0U;
    if (EVP_PKEY_get_octet_string_param(
            export_pkey.value().get(), OSSL_PKEY_PARAM_PUB_KEY, out.bytes.data(), out.bytes.size(), &written) != 1)
    {
        return ::score::crypto::make_unexpected(::score::crypto::daemon::common::DaemonErrorCode::kOperationFailed);
    }
    out.bytes.resize(written);
    return out;
}

::score::crypto::Expected<std::size_t, ::score::crypto::daemon::common::DaemonErrorCode> GetEcPublicKeyExportSize(
    const key_management::ProviderKeyHandle& handle,
    score::crypto::FormatType format)
{
    const auto checked = CheckRawEcExport(handle, format);
    if (!checked.has_value())
    {
        return ::score::crypto::make_unexpected(checked.error());
    }

    // The length comes from the same uncompressed copy ExportEcPublicKey() reads,
    // so the advertised size always matches the exported bytes.
    const auto export_pkey = PrepareUncompressedEcExport(handle);
    if (!export_pkey.has_value())
    {
        return ::score::crypto::make_unexpected(export_pkey.error());
    }
    return PublicPointSize(export_pkey.value().get());
}

}  // namespace score::crypto::daemon::provider::openssl
