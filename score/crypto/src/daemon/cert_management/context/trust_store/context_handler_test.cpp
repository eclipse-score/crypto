/*******************************************************************************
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
 *******************************************************************************/
// Unit tests for TrustStoreManagementContextHandler.

#include "score/crypto/src/daemon/cert_management/context/trust_store/context_handler.hpp"

#include "score/crypto/src/daemon/cert_management/context/trust_store/executor.hpp"
#include "score/crypto/src/daemon/cert_management/interfaces/cert_management_operations.hpp"
#include "score/crypto/src/daemon/common/context/handler_init_params.hpp"
#include "score/crypto/src/daemon/common/daemon_error.hpp"
#include "score/crypto/src/daemon/common/types.hpp"

#include <gtest/gtest.h>

#include <memory>

namespace
{
namespace cert = score::crypto::daemon::cert_management;
namespace cm_ops = score::crypto::daemon::cert_management::operations;
namespace common = score::crypto::daemon::common;
using Error = common::DaemonErrorCode;

// The tests below never reach the executor, so it has no parser and no service.
std::shared_ptr<const cert::TrustStoreManagementExecutor> MakeExecutor()
{
    return std::make_shared<cert::TrustStoreManagementExecutor>(nullptr, nullptr);
}

// An operation before initialization is refused without reaching the executor.
TEST(TrustStoreManagementContextHandlerTest, Execute_BeforeInitialization_IsInvalidOperation)
{
    cert::TrustStoreManagementContextHandler handler{MakeExecutor()};
    common::OperationIdentifier operation{};
    operation.operationAction = cm_ops::TRUST_STORE_ADD_CERT;
    common::RequestParameters request{};

    const auto result = handler.Execute(operation, request);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), Error::kInvalidOperation);
}

// A context is initialized once; a second initialization is refused.
TEST(TrustStoreManagementContextHandlerTest, InitializeContext_Twice_IsInvalidOperation)
{
    cert::TrustStoreManagementContextHandler handler{MakeExecutor()};
    common::InitializationParams params{};
    params.client_id = 1U;
    params.context_node_id = 0U;

    ASSERT_TRUE(handler.InitializeContext(params).has_value());
    const auto second = handler.InitializeContext(params);

    ASSERT_FALSE(second.has_value());
    EXPECT_EQ(second.error(), Error::kInvalidOperation);
}

}  // namespace
