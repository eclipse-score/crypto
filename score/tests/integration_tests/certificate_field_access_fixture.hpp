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

#ifndef SCORE_TESTS_INTEGRATION_TESTS_CERTIFICATE_FIELD_ACCESS_FIXTURE_HPP
#define SCORE_TESTS_INTEGRATION_TESTS_CERTIFICATE_FIELD_ACCESS_FIXTURE_HPP

#include <string_view>

namespace score::crypto::integration_test_fixtures
{

// Generated public Ed25519 certificate for the strict, same-certificate field
// access requirement. This fixture is NOT NIST data or a trust-chain fixture.
// The signing key existed only in a temporary host utility's memory; no private
// key was exported, embedded or deployed. Both encodings represent identical DER.
// Certificate serial: 0x2468. Issuer: UTF8String CN=Test Issuer.
// Validity: 2026-12-01 00:00:00 UTC through 2040-12-01 00:00:00 UTC.
// Subject has ten single-valued RDNs in exactly this order:
// CN=Field Access Test / O=Test Organization / OU=Test Unit / C=DE /
// ST=Bavaria / L=Munich / serialNumber=ECU-UID:000102030405060708090A0B0C0D0E0F /
// initials=FA / givenName=1HGCM82633A004352 / title=20261203120000Z.
// C, serialNumber and title use PrintableString; the others use UTF8String.
// The VIN simulates a backend-issued subject value. Parsing never sets a VIN.
// ECU-UID/VIN/timestamp meanings are test-profile conventions, not generic
// X.509 semantics or new crypto API validation/policy.
inline constexpr std::string_view kCompleteSubjectDerSha256{
    "8A22FC8D59B06B9D9B7D436768F7C11DC05E51A0003AA826A81337C618CE8AC8"};

inline constexpr std::string_view kCompleteSubjectDerHex =
    "308201B730820169A00302010202022468300506032B65703016311430120603"
    "5504030C0B5465737420497373756572301E170D323631323031303030303030"
    "5A170D3430313230313030303030305A3081F2311A301806035504030C114669"
    "656C64204163636573732054657374311A3018060355040A0C1154657374204F"
    "7267616E697A6174696F6E31123010060355040B0C095465737420556E697431"
    "0B30090603550406130244453110300E06035504080C0742617661726961310F"
    "300D06035504070C064D756E6963683131302F060355040513284543552D5549"
    "443A303030313032303330343035303630373038303930413042304330443045"
    "3046310B3009060355042B0C024641311A3018060355042A0C11314847434D38"
    "323633334130303433353231183016060355040C130F32303236313230333132"
    "303030305A302A300506032B65700321008491055D21E237DF969630888A246F"
    "EEE8F72093F9C33D8945E982E64567751E300506032B657003410093B486D196"
    "EDA2B7933B8B6FDE5D98E46DC70299015127212F941678B962A0994D838A8389"
    "C3857B3CF7B6334C9737BF477738EDBDA08681A22207F25BEA8702";

inline constexpr std::string_view kCompleteSubjectPem =
    "-----BEGIN CERTIFICATE-----\n"
    "MIIBtzCCAWmgAwIBAgICJGgwBQYDK2VwMBYxFDASBgNVBAMMC1Rlc3QgSXNzdWVy\n"
    "MB4XDTI2MTIwMTAwMDAwMFoXDTQwMTIwMTAwMDAwMFowgfIxGjAYBgNVBAMMEUZp\n"
    "ZWxkIEFjY2VzcyBUZXN0MRowGAYDVQQKDBFUZXN0IE9yZ2FuaXphdGlvbjESMBAG\n"
    "A1UECwwJVGVzdCBVbml0MQswCQYDVQQGEwJERTEQMA4GA1UECAwHQmF2YXJpYTEP\n"
    "MA0GA1UEBwwGTXVuaWNoMTEwLwYDVQQFEyhFQ1UtVUlEOjAwMDEwMjAzMDQwNTA2\n"
    "MDcwODA5MEEwQjBDMEQwRTBGMQswCQYDVQQrDAJGQTEaMBgGA1UEKgwRMUhHQ004\n"
    "MjYzM0EwMDQzNTIxGDAWBgNVBAwTDzIwMjYxMjAzMTIwMDAwWjAqMAUGAytlcAMh\n"
    "AISRBV0h4jfflpYwiIokb+7o9yCT+cM9iUXpguZFZ3UeMAUGAytlcANBAJO0htGW\n"
    "7aK3kzuLb95dmORtxwKZAVEnIS+UFni5YqCZTYOKg4nDhXs897YzTJc3v0d3OO29\n"
    "oIaBoiIH8lvqhwI=\n"
    "-----END CERTIFICATE-----\n";

}  // namespace score::crypto::integration_test_fixtures

#endif  // SCORE_TESTS_INTEGRATION_TESTS_CERTIFICATE_FIELD_ACCESS_FIXTURE_HPP
