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

#ifndef SCORE_CRYPTO_CONTEXTS_SRC_SIZE_CONVERSION_HPP
#define SCORE_CRYPTO_CONTEXTS_SRC_SIZE_CONVERSION_HPP

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>

namespace score
{

namespace crypto
{

// A size or count from a response as std::size_t; empty when the value does not fit.
constexpr std::optional<std::size_t> ToSize(const std::uint64_t value) noexcept
{
    if (value > std::numeric_limits<std::size_t>::max())
    {
        return std::nullopt;
    }
    return static_cast<std::size_t>(value);
}

}  // namespace crypto

}  // namespace score

#endif  // SCORE_CRYPTO_CONTEXTS_SRC_SIZE_CONVERSION_HPP