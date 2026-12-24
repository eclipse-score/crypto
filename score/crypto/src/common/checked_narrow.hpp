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

#ifndef SCORE_CRYPTO_SRC_COMMON_CHECKED_NARROW_HPP
#define SCORE_CRYPTO_SRC_COMMON_CHECKED_NARROW_HPP

#include <cstddef>
#include <cstdint>
#include <limits>
#include <optional>
#include <type_traits>

namespace score
{

namespace crypto
{

/**
 * @brief safely narrowing a uint64_t value into To
 * @tparam To the return type if the output is not nullopt (must be std::size_t or std::uint32_t)
 * @param  value  value to be checked
 * @return cast_value or nullopt
 */
template <typename To>
constexpr std::optional<To> CheckedNarrow(const std::uint64_t value) noexcept
{
    static_assert(std::is_same_v<To, std::size_t> || std::is_same_v<To, std::uint32_t>,
                  "CheckedNarrow: To must be std::size_t or std::uint32_t");
    if (value > static_cast<std::uint64_t>(std::numeric_limits<To>::max()))
    {
        return std::nullopt;
    }
    return static_cast<To>(value);
}

} // namespace crypto

} // namespace score

#endif  // SCORE_CRYPTO_SRC_COMMON_CHECKED_NARROW_HPP
