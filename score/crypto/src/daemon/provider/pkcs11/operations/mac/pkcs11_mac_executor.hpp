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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_PKCS11_OPERATIONS_MAC_PKCS11_MAC_EXECUTOR_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_PKCS11_OPERATIONS_MAC_PKCS11_MAC_EXECUTOR_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"
#include "score/crypto/src/daemon/provider/pkcs11/operations/mac/pkcs11_mac_context.hpp"
#include "score/crypto/types/common.hpp"  // OperationMode

#include <pkcs11.h>

#include <cstddef>
#include <cstdint>

namespace score::crypto::daemon::provider::pkcs11
{

class Pkcs11Module;

/// @brief Executor (visitor) that translates generic MAC operation IDs to
///        PKCS#11 C_Sign* / C_Verify* calls.
///
/// ### Operation mapping
///   MAC_INIT    → C_SignInit, moves to STREAM_INITIALIZED
///   MAC_UPDATE  → C_SignUpdate
///   MAC_FINALIZE → C_SignFinal  (returns MAC bytes)
///   MAC_VERIFY  → C_SignFinal  + constant-time compare with expected tag
///   MAC_SS      → C_SignInit + C_Sign, or C_VerifyInit + C_Verify in verify mode
///
/// ### Key usage and verify path
///   The current streaming verify path (Init → Update → Verify) feeds data via
///   C_Sign* and finalises with C_SignFinal, then compares. This requires
///   CKA_SIGN=true on the key.
///
///   PKCS#11 also provides symmetric C_Verify* APIs (C_VerifyInit /
///   C_VerifyUpdate / C_VerifyFinal) that require only CKA_VERIFY=true and
///   avoid materialising the computed tag.  Full use of C_Verify* for the
///   streaming path would require knowing at MAC_INIT time whether the
///   operation will end with MAC_FINALIZE or MAC_VERIFY — which in turn requires
///   either a dual-context approach or deferred init.
///
///   ExecuteVerifyInit / ExecuteVerifyFinal are provided as first-class
///   wrappers for contexts created in verify mode and future dual-context support.
///
/// ### C_SignInit placement
///   InitializeContext() makes no token call and leaves the context IDLE.
///   MAC_INIT calls C_SignInit or C_VerifyInit, so a key the token refuses fails on MAC_INIT.
///   STREAM_INITIALIZED and STREAM_ACTIVE both hold a token operation, and MAC_SS is accepted only in IDLE.
///   All PKCS#11 dispatch lives inside this executor.
class Pkcs11MacExecutor final
{
  public:
    /// @brief Construct executor with a reference to the initialised PKCS#11 module.
    explicit Pkcs11MacExecutor(const Pkcs11Module& module) noexcept;

    /// @brief Construct executor over an explicit function list, for tests that stub the token.
    explicit Pkcs11MacExecutor(CK_FUNCTION_LIST& function_list) noexcept;

    ~Pkcs11MacExecutor() = default;

    Pkcs11MacExecutor(const Pkcs11MacExecutor&) = delete;
    Pkcs11MacExecutor& operator=(const Pkcs11MacExecutor&) = delete;
    Pkcs11MacExecutor(Pkcs11MacExecutor&&) noexcept = default;
    Pkcs11MacExecutor& operator=(Pkcs11MacExecutor&&) noexcept = default;

    /// @brief Dispatch a MAC operation to the corresponding C_Sign* or C_Verify* call(s).
    ///
    /// @param ctx              Stable per-context parameters (session, mechanism, key, mac_size, mode).
    /// @param operationAction  MAC operation action (MAC_UPDATE, MAC_FINALIZE, etc.).
    /// @param request          Operation config with input/output parameters.
    /// @param currentState     Current streaming state of the handler.
    /// @param nextState        Output: the state the handler should transition to on success.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> Execute(
        Pkcs11MacExecutionContext& ctx,
        common::OperationAction operationAction,
        common::RequestParameters& request,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState) noexcept;

    /// @brief Abort any active sign or verify operation.
    ///
    /// For the sign path (kGenerate), calls C_SignFinal with a dummy buffer.
    /// For the verify path (kVerify), calls C_VerifyFinal with a dummy tag.
    /// @return Success when the session holds no operation afterwards, including when none was active.
    ///         Otherwise the mapped PKCS#11 error of a failure that may leave the operation open.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> Abort(
        CK_SESSION_HANDLE session,
        score::crypto::OperationMode operation_mode) noexcept;

  private:
    /// @brief Validate a streaming action against the current state.
    [[nodiscard]] static Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
    ValidateStreamTransition(common::OperationAction action,
                             common::StreamOperationState currentState,
                             common::StreamOperationState& nextState) noexcept;

    // --- Per-action dispatch helpers (called from Execute) ---------------------

    /// @brief State after a token call failed in UPDATE, FINALIZE or VERIFY.
    /// @return IDLE when Abort() confirms no operation is left, otherwise @p currentState.
    [[nodiscard]] common::StreamOperationState EndFailedOperation(Pkcs11MacExecutionContext& ctx,
                                                                  common::StreamOperationState currentState) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleInit(
        Pkcs11MacExecutionContext& ctx,
        bool use_verify,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleUpdate(
        Pkcs11MacExecutionContext& ctx,
        bool use_verify,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState,
        common::RequestParameters& request) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleFinal(
        Pkcs11MacExecutionContext& ctx,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState,
        common::RequestParameters& request) noexcept;

    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> HandleVerify(
        Pkcs11MacExecutionContext& ctx,
        bool use_verify,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState,
        common::RequestParameters& request) noexcept;

    /// @brief Call C_SignInit(session, mechanism, key_object).
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteSignInit(CK_SESSION_HANDLE session, CK_MECHANISM& mechanism, CK_OBJECT_HANDLE key_object) noexcept;

    /// @brief Call C_SignUpdate with @p data.
    ///        An empty chunk makes no token call.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> ExecuteSignUpdate(
        CK_SESSION_HANDLE session,
        score::cpp::span<const std::uint8_t> data) noexcept;

    /// @brief Call C_SignFinal, writing the tag to @p tag.
    /// @pre @p tag holds at least the MAC size.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode> ExecuteSignFinal(
        CK_SESSION_HANDLE session,
        score::cpp::span<std::uint8_t> tag) noexcept;

    /// @brief Single-shot MAC with the single-part API: C_SignInit + C_Sign.
    ///        Data in request[0], which may be empty, and the tag output buffer in request[1].
    ///        A sign operation left open on the token is ended before C_SignInit.
    /// @return The tag length C_Sign reports, kInsufficientBufferSize for a buffer below @p mac_size, or the mapped
    ///         token error when C_Sign fails.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteSignSingleShot(CK_SESSION_HANDLE session,
                          CK_MECHANISM& mechanism,
                          CK_OBJECT_HANDLE key_object,
                          std::size_t mac_size,
                          common::RequestParameters& request) noexcept;

    /// @brief Compute MAC over streamed data and compare with expected tag (constant-time).
    ///        MAC_INIT starts the C_Sign* operation.
    ///        This call finalises it and compares the tag.
    /// @pre @p expected_tag holds exactly @p mac_size bytes.
    /// @return A bool verdict, or kAlgorithmExecutionFailed when C_SignFinal fails or returns a tag of another size.
    ///
    ///        NOTE: requires CKA_SIGN=true.  For keys with CKA_SIGN=false /
    ///        CKA_VERIFY=true use ExecuteVerifyFinal() after a C_VerifyInit +
    ///        C_VerifyUpdate chain.  See TODO in pkcs11_mac_executor.cpp.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteSignVerify(CK_SESSION_HANDLE session,
                      std::size_t mac_size,
                      score::cpp::span<const std::uint8_t> expected_tag) noexcept;

    /// @brief Call C_VerifyInit(session, mechanism, key_object).
    ///        Use when the key has CKA_VERIFY=true.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteVerifyInit(CK_SESSION_HANDLE session, CK_MECHANISM& mechanism, CK_OBJECT_HANDLE key_object) noexcept;

    /// @brief Call C_VerifyUpdate with @p data.
    ///        An empty chunk makes no token call.
    ///        Symmetric counterpart of ExecuteSignUpdate for the verify path.
    [[nodiscard]] Expected<std::monostate, score::crypto::daemon::common::DaemonErrorCode> ExecuteVerifyUpdate(
        CK_SESSION_HANDLE session,
        score::cpp::span<const std::uint8_t> data) noexcept;

    /// @brief Call C_VerifyFinal with the expected tag.
    ///        Returns ResponseParameters{bool: true on a match}.
    ///        Must be preceded by ExecuteVerifyInit + zero or more ExecuteVerifyUpdate calls.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteVerifyFinal(CK_SESSION_HANDLE session, const uint8_t* expected_tag, std::size_t tag_len) noexcept;

    /// @brief Single-shot verify with the single-part API: C_VerifyInit + C_Verify.
    ///        Symmetric counterpart of ExecuteSignSingleShot for keys with CKA_VERIFY=true.
    ///        Data in request[0], which may be empty, and the expected tag in request[1].
    ///        A verify operation left open on the token is ended before C_VerifyInit.
    /// @return A bool verdict, kInvalidArgument for a tag of another size than @p mac_size, or the mapped token error
    ///         when C_Verify fails for a reason other than a mismatch.
    [[nodiscard]] Expected<common::ResponseParameters, score::crypto::daemon::common::DaemonErrorCode>
    ExecuteVerifySingleShot(CK_SESSION_HANDLE session,
                            CK_MECHANISM& mechanism,
                            CK_OBJECT_HANDLE key_object,
                            std::size_t mac_size,
                            common::RequestParameters& request) noexcept;

    CK_FUNCTION_LIST* m_functionList;
};

}  // namespace score::crypto::daemon::provider::pkcs11

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_PKCS11_OPERATIONS_MAC_PKCS11_MAC_EXECUTOR_HPP
