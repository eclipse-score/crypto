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

#include "score/crypto/src/daemon/provider/score_provider/openssl/cert_management/detail/openssl_revocation_coverage.hpp"

#include "score/crypto/types/certificate.hpp"

#include <openssl/x509.h>

#include <algorithm>
#include <cstdint>

namespace score::crypto::daemon::provider::openssl::detail
{

namespace
{

bool IsUnavailableCrlError(int x509_err)
{
    switch (x509_err)
    {
        case X509_V_ERR_UNABLE_TO_GET_CRL:
        case X509_V_ERR_UNABLE_TO_GET_CRL_ISSUER:
        case X509_V_ERR_UNABLE_TO_DECRYPT_CRL_SIGNATURE:
        case X509_V_ERR_CRL_NOT_YET_VALID:
        case X509_V_ERR_CRL_HAS_EXPIRED:
            return true;
        default:
            return false;
    }
}

// A CRL is fresh when the verification time lies within its thisUpdate/nextUpdate window and both times are present.
bool IsFresh(const score::crypto::CrlMetadata& times, std::int64_t verification_time)
{
    return times.this_update != 0 && times.this_update <= verification_time && times.next_update != 0 &&
           times.next_update >= verification_time;
}

}  // namespace

int VerifyCrlCoverageCallback(int ok, X509_STORE_CTX* ctx)
{
    if (ok == 1)
        return 1;

    auto* state = static_cast<RevocationCoverageState*>(X509_STORE_CTX_get_app_data(ctx));
    if (state != nullptr && X509_STORE_CTX_get_error(ctx) == X509_V_ERR_CERT_REVOKED)
        state->revoking_crl = X509_STORE_CTX_get0_current_crl(ctx);
    if (state == nullptr || !state->best_effort || !IsUnavailableCrlError(X509_STORE_CTX_get_error(ctx)))
        return 0;

    X509_STORE_CTX_set_error(ctx, X509_V_OK);
    return 1;
}

X509_STORE_CTX_cert_crl_fn DefaultCertCrlCheck()
{
    UniqueX509Store store{X509_STORE_new()};
    UniqueX509StoreCtx ctx{X509_STORE_CTX_new()};
    if (!store || !ctx || X509_STORE_CTX_init(ctx.get(), store.get(), nullptr, nullptr) != 1)
        return nullptr;
    const X509_STORE_CTX_cert_crl_fn check = X509_STORE_CTX_get_cert_crl(ctx.get());
    // The recorder delegates to the returned check, so returning the recorder itself would make it call itself.
    return check == &RecordCrlUse ? nullptr : check;
}

int RecordCrlUse(X509_STORE_CTX* ctx, X509_CRL* crl, X509* certificate)
{
    auto* state = static_cast<RevocationCoverageState*>(X509_STORE_CTX_get_app_data(ctx));
    if (state == nullptr || state->default_cert_crl == nullptr)
    {
        X509_STORE_CTX_set_error(ctx, X509_V_ERR_UNSPECIFIED);
        return 0;
    }
    if (std::find(state->used_crls.begin(), state->used_crls.end(), crl) == state->used_crls.end())
        state->used_crls.push_back(crl);
    return state->default_cert_crl(ctx, crl, certificate);
}

bool IsRevocationIndeterminate(const std::vector<ParsedCrl>& selected,
                               const X509_CRL* revoking_crl,
                               std::int64_t verification_time)
{
    if (revoking_crl == nullptr)
        return true;

    for (const auto& candidate : selected)
    {
        if (candidate.value.get() == revoking_crl)
            return !IsFresh(candidate.metadata, verification_time);
    }
    return true;
}

bool HasStaleRevocationEntry(const std::vector<ParsedCrl>& selected,
                             STACK_OF(X509) * verified_path,
                             std::int64_t verification_time)
{
    if (verified_path == nullptr)
        return false;

    for (const auto& candidate : selected)
    {
        if (IsFresh(candidate.metadata, verification_time))
            continue;

        for (int index = 0; index < sk_X509_num(verified_path); ++index)
        {
            X509* certificate = sk_X509_value(verified_path, index);
            if (certificate == nullptr ||
                X509_NAME_cmp(X509_CRL_get_issuer(candidate.value.get()), X509_get_issuer_name(certificate)) != 0)
                continue;

            X509_REVOKED* revoked = nullptr;
            if (X509_CRL_get0_by_serial(candidate.value.get(), &revoked, X509_get_serialNumber(certificate)) == 1)
                return true;
        }
    }
    return false;
}

}  // namespace score::crypto::daemon::provider::openssl::detail
