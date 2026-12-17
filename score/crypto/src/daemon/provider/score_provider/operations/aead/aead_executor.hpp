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

#ifndef SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPERATIONS_AEAD_AEAD_EXECUTOR_HPP
#define SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPERATIONS_AEAD_AEAD_EXECUTOR_HPP

#include "score/crypto/src/common/types.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"

namespace score::crypto::daemon::provider::score_provider::operations::aead
{

class ScoreAeadHandler;

/// @brief Stateless executor for AEAD operations under the score interface family.
///
/// Checks each request before the provider sees it: the actor, the direction, the stream state,
/// the parameter count and types, and the nonce, tag and output lengths.
/// It then calls the typed ScoreAeadHandler methods and packs their results.
/// A failed single-shot decryption has its output wiped here, whatever the provider left in it.
class AeadExecutor
{
  public:
    [[nodiscard]] Expected<common::ResponseParameters, common::DaemonErrorCode> Execute(
        ScoreAeadHandler& handler,
        const common::OperationIdentifier& operationId,
        common::RequestParameters& request);

  private:
    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteInit(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteUpdateAad(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteUpdate(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteFinalize(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteVerifyAndFinalize(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteEncryptSingleShot(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<common::ResponseParameters, common::DaemonErrorCode> ExecuteDecryptSingleShot(
        ScoreAeadHandler& handler,
        common::RequestParameters& request);

    [[nodiscard]] static Expected<std::monostate, common::DaemonErrorCode> ValidateStreamTransition(
        common::OperationAction action,
        common::StreamOperationState currentState,
        common::StreamOperationState& nextState);
};

}  // namespace score::crypto::daemon::provider::score_provider::operations::aead

#endif  // SCORE_CRYPTO_SRC_DAEMON_PROVIDER_SCORE_PROVIDER_OPERATIONS_AEAD_AEAD_EXECUTOR_HPP
