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

#include "score/crypto/contexts/src/size_conversion.hpp"

#include <gtest/gtest.h>

#include <cstddef>
#include <cstdint>
#include <limits>

namespace score
{

namespace crypto
{

TEST(SizeConversionTest, ConvertsZero)
{
    const auto result = ToSize(0U);
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), 0U);
}

TEST(SizeConversionTest, ConvertsMaxSize)
{
    const auto result = ToSize(std::numeric_limits<std::size_t>::max());
    ASSERT_TRUE(result.has_value());
    EXPECT_EQ(result.value(), std::numeric_limits<std::size_t>::max());
}

TEST(SizeConversionTest, RejectOverflow)
{
    if constexpr (sizeof(std::size_t) < sizeof(std::uint64_t))
    {
        const std::uint64_t too_large = static_cast<std::uint64_t>(std::numeric_limits<std::size_t>::max()) + 1U;
        const auto result = ToSize(too_large);
        EXPECT_FALSE(result.has_value());
    }
}

}  // namespace crypto

}  // namespace score