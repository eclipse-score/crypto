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

#include "score/crypto/src/common/checked_narrow.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <limits>

namespace score
{

namespace crypto
{

TEST(CheckedNarrowTest, ConvertsZero)
{
    const auto result = CheckedNarrow<std::size_t>(0U);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), 0U);
}

TEST(CheckedNarrowTest, ConvertsMaxSize)
{
    const auto result = CheckedNarrow<std::size_t>(std::numeric_limits<std::size_t>::max());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), std::numeric_limits<std::size_t>::max());
}

TEST(CheckedNarrowTest, RejectOverflow)
{
    const std::uint64_t too_large = static_cast<std::uint64_t>(std::numeric_limits<std::uint32_t>::max()) + 1ULL;
    const auto result = CheckedNarrow<std::uint32_t>(too_large);
    EXPECT_FALSE(result.has_value());
}

TEST(CheckedNarrowTest, ConvertToMaxAllowed)
{
    const auto result = CheckedNarrow<std::uint32_t>(std::numeric_limits<std::uint32_t>::max());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), std::numeric_limits<std::uint32_t>::max());
}

TEST(CheckedNarrowTest, ConvertToMinAllowed)
{
    const auto result = CheckedNarrow<std::uint32_t>(0U);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), 0U);
}

}  // namespace crypto

}  // namespace score
