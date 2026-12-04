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

#include "score/crypto/types/distinguished_name.hpp"

#include <gtest/gtest.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <type_traits>
#include <utility>
#include <vector>

namespace score::crypto
{
namespace
{

static_assert(std::is_same_v<decltype(std::declval<const DistinguishedName&>().GetFirstValue("")),
                             const DistinguishedNameAttribute*>);
static_assert(std::is_same_v<decltype(std::declval<const DistinguishedName&>().GetValues("")),
                             std::vector<std::reference_wrapper<const DistinguishedNameAttribute>>>);
// Check the method's exception specification independently of string_view construction.
static_assert(
    noexcept(std::declval<const DistinguishedName&>().GetFirstValue(std::declval<std::string_view>())));

struct KnownOidCase
{
    const char* name;
    std::string_view oid;
    std::string_view expected_oid;
};

constexpr std::array<KnownOidCase, 10U> kKnownOids{{
    {"CommonName", distinguished_name_oids::kCommonName, "2.5.4.3"},
    {"Organization", distinguished_name_oids::kOrganization, "2.5.4.10"},
    {"OrganizationalUnit", distinguished_name_oids::kOrganizationalUnit, "2.5.4.11"},
    {"Country", distinguished_name_oids::kCountry, "2.5.4.6"},
    {"StateOrProvince", distinguished_name_oids::kStateOrProvince, "2.5.4.8"},
    {"Locality", distinguished_name_oids::kLocality, "2.5.4.7"},
    {"SerialNumber", distinguished_name_oids::kSerialNumber, "2.5.4.5"},
    {"Initials", distinguished_name_oids::kInitials, "2.5.4.43"},
    {"GivenName", distinguished_name_oids::kGivenName, "2.5.4.42"},
    {"Title", distinguished_name_oids::kTitle, "2.5.4.12"},
}};

class DistinguishedNameKnownOidTest : public ::testing::TestWithParam<KnownOidCase>
{
};

TEST_P(DistinguishedNameKnownOidTest, UsesStandardOidAndReturnsBorrowedAttribute)
{
    const auto& test_case = GetParam();
    EXPECT_EQ(test_case.oid, test_case.expected_oid);
    const DistinguishedName name{
        {{{std::string{test_case.expected_oid}, std::string{"value"}, {0x0CU, 0x05U, 'v', 'a', 'l', 'u', 'e'}}}}};

    const auto values = name.GetValues(test_case.oid);
    ASSERT_EQ(values.size(), 1U);
    EXPECT_EQ(&values.front().get(), &name.rdns.front().front());
    EXPECT_EQ(name.GetFirstValue(test_case.oid), &values.front().get());
    EXPECT_EQ(values.front().get().utf8_value, std::optional<std::string>{"value"});
}

INSTANTIATE_TEST_SUITE_P(AllKnownOids,
                         DistinguishedNameKnownOidTest,
                         ::testing::ValuesIn(kKnownOids),
                         [](const ::testing::TestParamInfo<KnownOidCase>& info) {
                             return info.param.name;
                         });

TEST(DistinguishedNameTest, MissingOidsReturnNoValues)
{
    const DistinguishedName empty{};
    const DistinguishedName populated{{{{"2.5.4.3", std::string{"A"}, {0x0CU, 0x01U, 'A'}}}}};
    for (const auto& test_case : kKnownOids)
    {
        SCOPED_TRACE(test_case.name);
        EXPECT_TRUE(empty.GetValues(test_case.oid).empty());
        EXPECT_EQ(empty.GetFirstValue(test_case.oid), nullptr);
        if (test_case.oid != distinguished_name_oids::kCommonName)
        {
            EXPECT_TRUE(populated.GetValues(test_case.oid).empty());
            EXPECT_EQ(populated.GetFirstValue(test_case.oid), nullptr);
        }
    }
    for (const auto oid : {std::string_view{"1.3.6.1.4.1.55555.7"}, std::string_view{}, std::string_view{"2.5.4.30"}})
    {
        EXPECT_TRUE(empty.GetValues(oid).empty());
        EXPECT_EQ(empty.GetFirstValue(oid), nullptr);
        EXPECT_TRUE(populated.GetValues(oid).empty());
        EXPECT_EQ(populated.GetFirstValue(oid), nullptr);
    }
}

TEST(DistinguishedNameTest, PreservesGroupsAndRepeatedAttributesInEncounteredOrder)
{
    const DistinguishedName name{{
        {{"2.5.4.11", std::string{"Z"}, {0x0CU, 0x01U, 'Z'}},
         {"2.5.4.3", std::string{"N"}, {0x0CU, 0x01U, 'N'}},
         {"2.5.4.11", std::string{"A"}, {0x0CU, 0x01U, 'A'}}},
        {},
        {{"2.5.4.11", std::string{"Z"}, {0x0CU, 0x01U, 'Z'}}},
    }};
    ASSERT_EQ(name.rdns.size(), 3U);
    EXPECT_EQ(name.rdns[0U].size(), 3U);
    EXPECT_TRUE(name.rdns[1U].empty());
    EXPECT_EQ(name.rdns[2U].size(), 1U);

    const auto values = name.GetValues(distinguished_name_oids::kOrganizationalUnit);
    ASSERT_EQ(values.size(), 3U);
    EXPECT_EQ(&values[0U].get(), &name.rdns[0U][0U]);
    EXPECT_EQ(&values[1U].get(), &name.rdns[0U][2U]);
    EXPECT_EQ(&values[2U].get(), &name.rdns[2U][0U]);
    EXPECT_EQ(name.GetFirstValue(distinguished_name_oids::kOrganizationalUnit), &values[0U].get());
    EXPECT_EQ(values[0U].get().utf8_value, std::optional<std::string>{"Z"});
    EXPECT_EQ(values[1U].get().utf8_value, std::optional<std::string>{"A"});
    EXPECT_EQ(values[2U].get(), values[0U].get());
}

TEST(DistinguishedNameTest, SupportsArbitraryOidsAndOpaqueDerWithoutText)
{
    const DistinguishedNameAttribute opaque{"1.3.6.1.4.1.55555.7", std::nullopt, {0x04U, 0x02U, 0x00U, 0xFFU}};
    const DistinguishedName name{{{opaque}}};
    const auto values = name.GetValues(opaque.oid);
    ASSERT_EQ(values.size(), 1U);
    ASSERT_NE(name.GetFirstValue(opaque.oid), nullptr);
    EXPECT_EQ(&values.front().get(), name.GetFirstValue(opaque.oid));
    EXPECT_FALSE(values.front().get().utf8_value.has_value());
    EXPECT_EQ(values.front().get().der_value, opaque.der_value);
    EXPECT_EQ(values.front().get(), opaque);
}

TEST(DistinguishedNameTest, EmptyConvertedTextIsDistinctFromAbsentText)
{
    const DistinguishedNameAttribute empty{"2.5.4.3", std::string{}, {0x0CU, 0x00U}};
    auto absent = empty;
    absent.utf8_value.reset();
    EXPECT_NE(empty, absent);
    EXPECT_FALSE(empty == absent);
    const DistinguishedName name{{{empty, absent}}};
    const auto values = name.GetValues(distinguished_name_oids::kCommonName);
    ASSERT_EQ(values.size(), 2U);
    ASSERT_TRUE(values[0U].get().utf8_value.has_value());
    EXPECT_TRUE(values[0U].get().utf8_value->empty());
    EXPECT_FALSE(values[1U].get().utf8_value.has_value());
    EXPECT_EQ(name.GetFirstValue(distinguished_name_oids::kCommonName), &values[0U].get());
    EXPECT_NE((DistinguishedName{{{empty}}}), (DistinguishedName{{{absent}}}));
}

TEST(DistinguishedNameTest, AttributeEqualityIncludesOidTextAndEveryDerByte)
{
    const DistinguishedNameAttribute original{"2.5.4.3", std::string{"A"}, {0x0CU, 0x01U, 'A'}};
    EXPECT_EQ(original, original);
    EXPECT_FALSE(original != original);
    auto changed = original;
    changed.oid = "2.5.4.10";
    EXPECT_NE(original, changed);
    changed = original;
    changed.utf8_value = "B";
    EXPECT_NE(original, changed);
    for (std::size_t index = 0U; index < original.der_value.size(); ++index)
    {
        SCOPED_TRACE(index);
        changed = original;
        changed.der_value[index] ^= 0x01U;
        EXPECT_NE(original, changed);
    }
    changed = original;
    changed.der_value.push_back(0x00U);
    EXPECT_NE(original, changed);
}

TEST(DistinguishedNameTest, NameEqualityIncludesRdnBoundariesAndBothOrders)
{
    const DistinguishedNameAttribute first{"2.5.4.3", std::string{"A"}, {0x0CU, 0x01U, 'A'}};
    const DistinguishedNameAttribute second{"2.5.4.10", std::string{"B"}, {0x0CU, 0x01U, 'B'}};
    const DistinguishedName grouped{{{first, second}}};
    const DistinguishedName separated{{{first}, {second}}};
    EXPECT_EQ(grouped, (DistinguishedName{{{first, second}}}));
    EXPECT_FALSE(grouped != grouped);
    EXPECT_NE(grouped, separated);
    EXPECT_NE(grouped, (DistinguishedName{{{second, first}}}));
    EXPECT_NE(separated, (DistinguishedName{{{second}, {first}}}));
    EXPECT_NE(grouped, (DistinguishedName{{{first, second, first}}}));
    EXPECT_EQ(DistinguishedName{}, DistinguishedName{});
    EXPECT_NE(DistinguishedName{}, (DistinguishedName{{{}}}));

    auto copy = grouped;
    EXPECT_EQ(copy, grouped);
    copy.rdns.front().front().der_value.back() = 'B';
    EXPECT_NE(copy, grouped);
    EXPECT_EQ(grouped.rdns.front().front(), first);
}

}  // namespace
}  // namespace score::crypto
