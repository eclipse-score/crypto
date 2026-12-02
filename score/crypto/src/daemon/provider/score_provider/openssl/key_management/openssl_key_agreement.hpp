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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_OPENSSL_KEY_AGREEMENT_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_OPENSSL_KEY_AGREEMENT_HPP

#include "score/crypto/src/daemon/common/algorithm_catalog.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/i_key_handler.hpp"
#include "score/crypto/src/daemon/key_management/interfaces/key_types.hpp"

namespace score::crypto::daemon::provider::openssl
{

/// Whether the ECDH scheme serves the key agreement row @p agreement.
///
/// @param agreement Catalog row naming the scheme, e.g. ECDH-P256.
/// @return true for an ECDH row on P-256, P-384 or P-521.
[[nodiscard]] bool IsEcdhSupported(const ::score::crypto::AlgorithmDescriptor& agreement) noexcept;

/// Whether a local key of row @p local_key may take part in the ECDH agreement @p agreement.
///
/// Checks metadata only, not the native key, its permissions or its owner.
/// @param agreement Catalog row naming the scheme, e.g. ECDH-P256.
/// @param local_key Row of the local key handle, e.g. ECDSA-P256. A signature
///        scheme row such as ECDSA-P256-SHA256 names no key and is refused.
/// @return true when IsEcdhSupported(@p agreement) holds and @p local_key is an EC key row
///         (not a signature scheme) on the same curve.
[[nodiscard]] bool IsEcdhKeySupported(const ::score::crypto::AlgorithmDescriptor& agreement,
                                      const ::score::crypto::AlgorithmDescriptor& local_key) noexcept;

/// Agrees a raw ECDH shared secret between a local EC private key and a peer public key.
///
/// The secret is the fixed-width X coordinate of the shared point (32, 48 or
/// 66 bytes), leading zero bytes included. It is returned as a non-exportable
/// SHARED-SECRET key owned by the returned handler; the caller registers it
/// and hands out only a logical resource ID. Of the requested permissions the
/// secret keeps kDerive only, and it can never be exported.
///
/// The peer key is decoded with ParseEcPublicKey() on the curve of the local
/// key; the format defaults to kRaw. The local key must carry kAgree on its
/// private half and passes OpenSSL parameter, private and pairwise checks
/// before its first use. A peer key equal to the local public key is refused.
/// @param provider_id Provider that owns @p request.private_key and the new secret.
/// @param request Agreement request; its pointers are only read during the call.
///        request.private_key_handler must be the handler that owns request.private_key.
/// @return The secret's handler, or
///         - kInvalidArgument for a null/empty peer key, an empty agreement row,
///           permissions outside kAll, a zero opaque_id, a missing or foreign handler,
///           a handler that does not own the key, or a peer key equal to the local key;
///         - kUnsupportedOperation when a KDF is requested;
///         - kUnsupportedAlgorithm for an output row other than SHARED-SECRET, a row that
///           is not an ECDH agreement, or a local key row on another curve;
///         - kInvalidFormat for a format other than kRaw/kDer or a malformed peer key;
///         - kCrossProviderIncompatible when the local key belongs to another provider;
///         - kIncompatibleKeyType for a symmetric local key, a native key off the expected
///           curve, or a peer key of another family or curve;
///         - kKeyOperationNotPermitted when the local key lacks kAgree;
///         - kKeyAgreementFailed when the local key fails validation or the derivation fails;
///         - kAllocationFailed when an OpenSSL context cannot be created.
[[nodiscard]] ::score::crypto::Expected<key_management::IKeyHandler::Sptr,
                                        ::score::crypto::daemon::common::DaemonErrorCode>
AgreeEcdh(::score::crypto::daemon::common::ProviderId provider_id, const key_management::KeyAgreeRequest& request);

}  // namespace score::crypto::daemon::provider::openssl

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPENSSL_KEY_MANAGEMENT_OPENSSL_KEY_AGREEMENT_HPP
