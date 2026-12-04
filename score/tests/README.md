<!-- ----------------------------------------------------------------------------
  Copyright (c) 2026 Contributors to the Eclipse Foundation

  See the NOTICE file(s) distributed with this work for additional
  information regarding copyright ownership.

  This program and the accompanying materials are made available under the
  terms of the Apache License Version 2.0 which is available at
  https://www.apache.org/licenses/LICENSE-2.0

  SPDX-License-Identifier: Apache-2.0
----------------------------------------------------------------------------- -->

# Tests

## Test Structure

| Folder | Type | Framework | Description |
|---|---|---|---|
| `demo/` | Demo / manual | Google Test | Multi-provider demo binaries (e.g. MAC with SoftHSM + OpenSSL) |
| `integration_tests/` | Integration | Google Test + pytest | End-to-end daemon tests running inside Docker containers |
| `key_management/` | Component | Google Test | Key config, access policy, key store, OpenSSL/PKCS#11 key handlers |
| `openssl/` | Component | Google Test | OpenSSL block-cipher operation tests |
| `provider_test/` | Component | Google Test | Provider construction, PKCS#11 provider, multi-token isolation |
| `softhsm/` | Integration | Google Test | SoftHSM-specific token and session tests |
| `config/` | Config | — | Shared runtime configs (e.g. `logging.json` for `mw::log`) |
| `test_vectors/` | Data | — | Known-answer test vectors (HMAC, AES, etc.) |
| `utility/` | Component | Google Test | Shared test utilities and helpers |

### Logging configuration

`tests/config/logging.json` configures `score::mw::log` for local development. It enables
verbose console output so all `LogDebug()` / `LogVerbose()` messages are visible.

Set the env var before running the daemon or any test binary:

```sh
export MW_LOG_CONFIG_FILE=tests/config/logging.json
```

To suppress debug output, simply omit the env var (the library default is `kWarn`).

### Unit tests (Bazel)

```sh
bazel test //score/...
```

### Integration tests (Docker + pytest)

The integration tests run the full daemon inside a Docker container with
SoftHSM configured.

```sh
# From the workspace root:
cd tests/integration_tests
pytest integration_test.py.py -v
```

#### Structured certificate DN acceptance coverage

[The public certificate API test](integration_tests/score_api_certificate_test.cpp)
uses `CreateCryptoStack` → `CreateCryptoContext` → certificate-management
`ParseCertificate` → `GetCertificateObject` against the separately deployed
daemon. The client test binary does not depend on or call OpenSSL.

[Test-only public certificate data](integration_tests/certificate_dn_fixture.hpp)
contains four unchanged public certificates from the official
[NIST PKITS v1.0.1 corpus](https://csrc.nist.gov/projects/pki-testing), with
matching PEM and hexadecimal DER encodings. A separate, explicitly
**generated non-NIST** [complete-subject fixture](integration_tests/certificate_field_access_fixture.hpp)
adds all ten required subject fields in one certificate. No private key is
embedded or deployed for either fixture source. The DER text is
decoded using the existing provider-neutral helper. Test expectations are
independently inspected literal numeric OIDs, UTF-8 values, value DER, RDN
boundaries/order, formatted names and certificate serials; they are not derived
from the production parser, codec or formatted-name getters.

**Provenance and verification:** the source is NIST's
[PKITS_data.zip](https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS_data.zip),
using its 2011 certificate data. The observed download SHA-256 is
`592f66030d2eff80fced7ad022e197d96b7ee4ccce7da9df9c9b2007b1665665`.
This is a pinned observed digest, not a claim that NIST publishes that checksum.
Each embedded DER and decoded PEM was compared byte-for-byte with its exact
archive member; SHA-256 values are recorded in the fixture header. Certificate
signatures were also verified on the host using their official NIST issuer
public keys (including the UTF8String intermediate's signature).
These host-only checks do not add OpenSSL to the client test binary. Certificate
names, validity dates, extensions, public keys, serials and signatures have not
been changed or re-signed. Only public certificate members were extracted.

The official [PKITS descriptions](https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PKITS.pdf)
identify these name cases in sections 4.3.2, 4.3.7, 4.3.8 and 4.3.9:

| Archive member (under `certs/`) | Verified subject data used here |
|---|---|
| RFC3280MandatoryAttributeTypesCACert.crt | C=US, O=Test Certificates 2011, DC=gov, DC=testcertificates, ST=Maryland, serialNumber=345, dnQualifier=CA; certificate serial hex 60 |
| RFC3280OptionalAttributeTypesCACert.crt | C=US, O=Test Certificates 2011, L=Gaithersburg, givenName=John, initials=Q, pseudonym=Fictitious, surname=CA, generationQualifier=III, title=M.D.; certificate serial hex 61 |
| NameOrderingCACert.crt | C=US, O=Test Certificates 2011, OU=Organizational Unit Name 1, OU=Organizational Unit Name 2, CN=Name Ordering CA; certificate serial hex 06 |
| ValidUTF8StringEncodedNamesTest9EE.crt | C=US (PrintableString), O=Test Certificates 2011 and CN=Valid UTF8String Encoded Names EE Certificate Test9 (UTF8String); certificate serial hex 01 |

| Acceptance criterion | Integration coverage, for both PEM and DER |
|---|---|
| Every listed attribute | CN, O, OU, C, ST, L, serialNumber, initials, givenName, title; first/all lookup, UTF-8 presence, complete value DER including tag and length |
| All ten in the same certificate | Separate generated non-NIST certificate; one test explicitly accesses all ten fields from the same daemon-backed snapshot, including ECU-UID, VIN and UTC creation timestamp; exact text/value DER and full RDN order checked |
| Missing attribute | Missing listed attributes in each subject/issuer and absent description OID `2.5.4.13` return null/empty; mandatory/optional CA subjects genuinely have no CN |
| Repeated attribute | Two OU values in the ordering certificate and two domainComponent values (`gov`, `testcertificates`) in the mandatory certificate; exact order, separate RDNs and distinct borrowed references |
| Multi-valued RDN | **NIST-only integration gap:** none in the inspected official corpora; retained synthetic unit coverage, not claimed as NIST integration coverage |
| Outside-list attribute | domainComponent `0.9.2342.19200300.100.1.25` and pseudonym `2.5.4.65` (`Fictitious`) through numeric-OID first/all lookup, with exact value DER |
| Non-ASCII value | **NIST-only integration gap:** none in the inspected official corpora; retained synthetic unit coverage. Official test9 exercises ASCII-valued UTF8String only |
| Distinct serial numbers | Subject DN serialNumber=`345` (PrintableString), certificate serial hex=`60`; issuer has no DN serialNumber |

The coverage boundary was checked by inspecting every subject and issuer in all
405 PKITS certificates and all 78 certificates in NIST's supplementary
[PathDiscoveryTestSuite.zip](https://csrc.nist.gov/CSRC/media/Projects/PKI-Testing/documents/PathDiscoveryTestSuite.zip)
(observed SHA-256
`ab0681c26ab4c940419842f49482633a7b8db4e6b86e2fb227ff72f009cf9415`).
Neither inspected corpus contains a multi-valued RDN or non-ASCII DN value.
Repeated OIDs in different RDNs are not multi-valued RDNs, and UTF8String alone
does not demonstrate non-ASCII handling. These two gaps remain in the NIST
coverage. The newly generated complete-subject certificate also uses only
single-valued RDNs and ASCII text; it does not fill those gaps. Existing
parser/type/codec unit edge cases remain synthetic and are not represented as
NIST certificates.

**Strict same-certificate field access:** the generated fixture contains
CN=`Field Access Test`, O=`Test Organization`, OU=`Test Unit`, C=`IN`,
ST=`Bavaria`, L=`Munich`, serialNumber=`ECU-UID:000102030405060708090A0B0C0D0E0F`,
initials=`FA`, givenName=`1HGCM82633A004352` (17-character VIN), and
title=`20261203120000Z` (UTC creation timestamp). The test reads every field
explicitly from the same `GetSubjectDn()` snapshot in both PEM and DER, checks
all ten independent literal UTF-8/value-DER expectations, decodes the ECU-UID
to its exact 16 bytes, and distinguishes the DN serial from certificate serial
hex `2468`. The title timestamp also differs from the validity start,
2026-12-01 00:00:00 UTC. The fixture's pinned SHA-256 is recorded in its header;
PEM/DER equivalence, signature and encoded subject data were checked on the host.
The signing key was generated only in memory and never exported. This is a
generated field-access fixture, not an official NIST vector or deployed trust
anchor. These meanings are test-profile conventions: the test does not claim
backend VIN issuance, full consumer integration, creation-time conversion APIs,
profile validation or authenticated clock integration.

The binary contains 66 certificate integration cases: 20 NIST per-listed-attribute,
8 missing-attribute, 4 repeated-attribute, 4 outside-list-OID, 2 UTF8String and
2 distinct-serial cases, plus 24 snapshot/repeated-lookup and explicit/scope-exit
resource-release cases (four official certificates × two encodings × three
lifecycle tests), and 2 generated same-certificate all-ten-field cases. The
existing 64 NIST cases are preserved. Existing formatted subject/issuer getters
remain checked.
This is public-API parsing/metadata transport coverage, not execution of NIST's
path-validation suite and not a claim of NIST certification. It does not change
trust roots, path policy, validity dates or the fixed IPC response-size limits.

The Bazel target is `//score/tests/integration_tests:integration_test`.
To select just the certificate scenario, pass
`--test_arg=-k --test_arg=test_score_api_certificate`. Container setup and
daemon deployment remain the responsibility of the existing integration runner.

#### SoftHSM token initialisation

The `init_softhsm_token` binary initialises a SoftHSM token and optionally
imports a pre-shared key:

```sh
# Initialise token only:
./init_softhsm_token --label "MyToken" --pin 1234 --so-pin 12345678

# Initialise token and import an HMAC key:
./init_softhsm_token --label "MyToken" --pin 1234 --so-pin 12345678 \
    --import-key-file /path/to/key.bin \
    --import-key-label "hmac_key" \
    --import-key-type GENERIC_SECRET
```

### Multi-token isolation test

```sh
bazel test //score/crypto/tests/provider_test:test_pkcs11_multi_token
```

This test validates that two SoftHSM tokens configured in the same process
maintain independent session pools and login state.
