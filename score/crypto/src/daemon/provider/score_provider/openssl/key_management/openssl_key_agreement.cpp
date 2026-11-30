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

#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_agreement.hpp"

#include "score/crypto/src/daemon/common/algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/detail/openssl_algorithm_info.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_asymmetric_key.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_cleanse_guard.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_error_log.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/detail/openssl_key_handle.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_ec_key_pair.hpp"
#include "score/crypto/src/daemon/provider/score_provider/openssl/key_management/openssl_key_handler.hpp"

#include <openssl/err.h>  // ERR_clear_error
#include <openssl/evp.h>  // EVP_PKEY_derive, EVP_PKEY_eq, EVP_PKEY_parameters_eq, EVP_PKEY_*_check

#include "score/mw/log/logging.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string_view>
#include <utility>
#include <vector>

namespace score::crypto::daemon::provider::openssl
{

namespace
{
constexpr std::string_view kLogPrefix = "[OPENSSL_KEY_AGREEMENT] ";
constexpr auto kSharedSecretAlgorithm = *::score::crypto::GetAlgorithmDescriptor(Algorithm::kSharedSecret);

using Error = ::score::crypto::daemon::common::DaemonErrorCode;
using Permission = ::score::crypto::KeyOperationPermission;

::score::crypto::Expected<void, Error> Reject(Error error, std::string_view reason)
{
    score::mw::log::LogError() << kLogPrefix << "AgreeEcdh: " << reason;
    return ::score::crypto::make_unexpected(error);
}

/// Checks every request field that needs no native key, in the documented error order.
::score::crypto::Expected<void, Error> CheckAgreeRequest(common::ProviderId provider_id,
                                                         const key_management::KeyAgreeRequest& request)
{
    if ((request.peer_public_key == nullptr) || (request.peer_public_key_size == 0U))
    {
        return Reject(Error::kInvalidArgument, "empty peer public key");
    }
    if (request.kdf.has_value())
    {
        return Reject(Error::kUnsupportedOperation, "a KDF is not supported; only the raw secret is produced");
    }
    // An omitted descriptor means raw agreement material. Producing an AES/HMAC
    // key instead requires a KDF; never relabel the raw ECDH bytes as such a key.
    if (!detail::IsSameAlgorithm(request.output_algorithm, AlgorithmDescriptor{}) &&
        !detail::IsSameAlgorithm(request.output_algorithm, kSharedSecretAlgorithm))
    {
        return Reject(Error::kUnsupportedAlgorithm, "the output must be SHARED-SECRET");
    }
    if (request.agreement_algorithm.id == Algorithm::kUnknown)
    {
        return Reject(Error::kInvalidArgument, "no agreement algorithm");
    }
    if (!IsEcdhSupported(request.agreement_algorithm))
    {
        return Reject(Error::kUnsupportedAlgorithm, "the agreement algorithm is not an ECDH scheme");
    }

    const auto format = request.public_key_format.value_or(score::crypto::FormatType::kRaw);
    if ((format != score::crypto::FormatType::kRaw) && (format != score::crypto::FormatType::kDer))
    {
        return Reject(Error::kInvalidFormat, "the peer public key must be raw or DER");
    }
    const auto permissions = static_cast<std::uint32_t>(request.permissions);
    if ((permissions & ~static_cast<std::uint32_t>(Permission::kAll)) != 0U)
    {
        return Reject(Error::kInvalidArgument, "secret permissions outside kAll");
    }

    // Check provider ownership and representation before interpreting opaque_id.
    const auto& handle = request.private_key;
    if ((provider_id == common::kInvalidProviderId) || (handle.provider_id != provider_id))
    {
        return Reject(Error::kCrossProviderIncompatible, "the local key belongs to another provider");
    }
    if (!handle.is_asymmetric)
    {
        return Reject(Error::kIncompatibleKeyType, "the local key is not an asymmetric key");
    }
    if (handle.opaque_id == 0U)
    {
        return Reject(Error::kInvalidArgument, "the local key has no native key");
    }
    if ((request.private_key_handler == nullptr) || (request.private_key_handler->GetProviderId() != provider_id))
    {
        return Reject(Error::kInvalidArgument, "the local key has no handler of this provider");
    }
    if (!IsEcdhKeySupported(request.agreement_algorithm, handle.algorithm))
    {
        return Reject(Error::kUnsupportedAlgorithm, "the local key is not an EC key on the agreement curve");
    }

    const auto granted_permissions = key_management::GrantedPermissionsFor(handle, Permission::kAgree);
    if (!score::crypto::HasPermission(granted_permissions, Permission::kAgree))
    {
        return Reject(Error::kKeyOperationNotPermitted, "the local key does not grant kAgree");
    }
    return {};
}

/// Validates the borrowed native local key before its private scalar is first used.
///
/// Imported keys are not validated at import time, so a key whose public
/// point does not match its scalar is caught here.
::score::crypto::Expected<void, Error> CheckLocalEcKey(EVP_PKEY* pkey)
{
    ERR_clear_error();
    const detail::EvpPkeyCtxPtr check_ctx{EVP_PKEY_CTX_new_from_pkey(nullptr, pkey, nullptr)};
    if (!check_ctx)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_CTX_new_from_pkey");
        return ::score::crypto::make_unexpected(Error::kAllocationFailed);
    }
    ERR_clear_error();
    if (EVP_PKEY_param_check(check_ctx.get()) != 1)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_param_check");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }
    ERR_clear_error();
    if (EVP_PKEY_private_check(check_ctx.get()) != 1)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_private_check");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }
    ERR_clear_error();
    if (EVP_PKEY_pairwise_check(check_ctx.get()) != 1)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_pairwise_check");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }
    return {};
}

/// Derives the raw ECDH secret into @p secret, whose size is the curve's field size.
///
/// Both keys are borrowed and have been validated by the caller.
::score::crypto::Expected<void, Error> DeriveEcdhSecret(EVP_PKEY* private_key,
                                                        EVP_PKEY* peer_public_key,
                                                        std::vector<std::uint8_t>& secret)
{
    ERR_clear_error();
    const detail::EvpPkeyCtxPtr context{EVP_PKEY_CTX_new_from_pkey(nullptr, private_key, nullptr)};
    if (!context)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_CTX_new_from_pkey");
        return ::score::crypto::make_unexpected(Error::kAllocationFailed);
    }
    ERR_clear_error();
    if (EVP_PKEY_derive_init(context.get()) <= 0)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_derive_init");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }
    ERR_clear_error();
    if (EVP_PKEY_derive_set_peer(context.get(), peer_public_key) <= 0)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_derive_set_peer");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }

    std::size_t secret_length{0U};
    ERR_clear_error();
    if (EVP_PKEY_derive(context.get(), nullptr, &secret_length) <= 0)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_derive (size query)");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }
    if ((secret.empty()) || (secret_length != secret.size()))
    {
        return Reject(Error::kKeyAgreementFailed, "the secret size does not match the EC field size");
    }
    ERR_clear_error();
    if (EVP_PKEY_derive(context.get(), secret.data(), &secret_length) <= 0)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_derive");
        return ::score::crypto::make_unexpected(Error::kKeyAgreementFailed);
    }
    // ECDH yields a fixed-width field element; a shorter result would drop leading zero bytes.
    if (secret_length != secret.size())
    {
        return Reject(Error::kKeyAgreementFailed, "the derivation returned a short secret");
    }
    return {};
}
}  // namespace

bool IsEcdhSupported(const ::score::crypto::AlgorithmDescriptor& agreement) noexcept
{
    return (agreement.category == ::score::crypto::AlgorithmCategory::kKeyAgreement) &&
           (agreement.key_type == ::score::crypto::KeyType::kEcc) &&
           (detail::ToOpenSslGroupName(agreement.curve) != nullptr);
}

bool IsEcdhKeySupported(const ::score::crypto::AlgorithmDescriptor& agreement,
                        const ::score::crypto::AlgorithmDescriptor& local_key) noexcept
{
    return IsEcdhSupported(agreement) && IsEcKeySupported(local_key) &&
           (local_key.category != ::score::crypto::AlgorithmCategory::kSignature) &&
           (local_key.curve == agreement.curve);
}

::score::crypto::Expected<key_management::IKeyHandler::Sptr, ::score::crypto::daemon::common::DaemonErrorCode>
AgreeEcdh(::score::crypto::daemon::common::ProviderId provider_id, const key_management::KeyAgreeRequest& request)
{
    const auto checked = CheckAgreeRequest(provider_id, request);
    if (!checked.has_value())
    {
        return ::score::crypto::make_unexpected(checked.error());
    }

    // Borrow the native key from the handler the executor pins for this call.
    const auto& handle = request.private_key;
    // NOLINTNEXTLINE(cppcoreguidelines-pro-type-static-cast-downcast)
    auto* const handler = static_cast<OpenSslKeyHandler*>(request.private_key_handler);
    EVP_PKEY* const pkey = handler->GetPkey();
    if ((pkey == nullptr) ||
        (static_cast<std::uint64_t>(reinterpret_cast<std::uintptr_t>(pkey)) !=  // NOLINT(*-reinterpret-cast)
         handle.opaque_id))
    {
        score::mw::log::LogError() << kLogPrefix << "AgreeEcdh: the handler does not own the local key";
        return ::score::crypto::make_unexpected(Error::kInvalidArgument);
    }
    if (!IsEcKeyOnCurve(pkey, handle.algorithm))
    {
        score::mw::log::LogError() << kLogPrefix << "AgreeEcdh: the native local key is not on the expected curve";
        return ::score::crypto::make_unexpected(Error::kIncompatibleKeyType);
    }
    // Imported keys are validated on first use only; the key material never
    // changes afterwards, so later agreements can rely on that result.
    if (!handler->IsAgreementKeyValidated())
    {
        const auto local_checked = CheckLocalEcKey(pkey);
        if (!local_checked.has_value())
        {
            return ::score::crypto::make_unexpected(local_checked.error());
        }
        handler->MarkAgreementKeyValidated();
    }

    auto peer_key = ParseEcPublicKey(handle.algorithm,
                                     request.peer_public_key,
                                     request.peer_public_key_size,
                                     request.public_key_format.value_or(score::crypto::FormatType::kRaw));
    if (!peer_key.has_value())
    {
        return ::score::crypto::make_unexpected(peer_key.error());
    }
    ERR_clear_error();
    if (EVP_PKEY_parameters_eq(pkey, peer_key.value().get()) != 1)
    {
        detail::LogOpenSslErrors(kLogPrefix, "AgreeEcdh: EVP_PKEY_parameters_eq");
        return ::score::crypto::make_unexpected(Error::kIncompatibleKeyType);
    }
    // Agreeing with one's own public key yields a secret no peer contributed to.
    ERR_clear_error();
    if (EVP_PKEY_eq(pkey, peer_key.value().get()) == 1)
    {
        score::mw::log::LogError() << kLogPrefix << "AgreeEcdh: the peer public key is the local public key";
        return ::score::crypto::make_unexpected(Error::kInvalidArgument);
    }
    ERR_clear_error();

    std::vector<std::uint8_t> secret(::score::crypto::daemon::common::EcFieldSize(handle.algorithm));
    const detail::CleanseGuard cleanse{secret};
    const auto derived = DeriveEcdhSecret(pkey, peer_key.value().get(), secret);
    if (!derived.has_value())
    {
        return ::score::crypto::make_unexpected(derived.error());
    }
    // The raw secret only feeds a KDF, so kDerive is the one operation it may keep.
    const auto secret_handle = detail::MakeKeyHandle(
        provider_id, kSharedSecretAlgorithm, request.permissions & Permission::kDerive, secret);

    // Only the owning handler leaves this function. The executor registers it
    // and returns a logical resource ID, never the secret bytes or native pointer.
    return std::make_shared<OpenSslKeyHandler>(std::move(secret), secret_handle);
}

}  // namespace score::crypto::daemon::provider::openssl
