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

// Test scope
// These Linux integration tests call the public liboqs C API directly through the native Bazel build.
// Each ML-KEM parameter set must produce matching shared secrets at both ends of a key exchange.
// Each ML-DSA parameter set must accept the original message and reject a one-bit change.
//
// Both sides use the same library. These checks cover internal consistency only. They do not exercise
// the S-CORE PQC provider or establish FIPS 203 or FIPS 204 conformance against independent test vectors.

#include <gtest/gtest.h>
#include <oqs/oqs.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

namespace
{

// GoogleTest passes each algorithm name to GetParam() and runs setup and teardown once per suite.
class LiboqsTest : public ::testing::TestWithParam<const char*>
{
  protected:
    static void SetUpTestSuite()
    {
        OQS_init();
    }

    static void TearDownTestSuite()
    {
        OQS_destroy();
    }
};

class MlKemTest : public LiboqsTest
{
};

TEST_P(MlKemTest, EncapsulationAndDecapsulationProduceTheSameSecret)
{
    const std::unique_ptr<OQS_KEM, decltype(&OQS_KEM_free)> kem{OQS_KEM_new(GetParam()), OQS_KEM_free};
    ASSERT_NE(kem, nullptr);

    // Key and ciphertext sizes vary across parameter sets. Use the sizes reported by the selected implementation.
    std::vector<std::uint8_t> public_key(kem->length_public_key);
    std::vector<std::uint8_t> secret_key(kem->length_secret_key);
    std::vector<std::uint8_t> ciphertext(kem->length_ciphertext);
    std::vector<std::uint8_t> sender_secret(kem->length_shared_secret);
    std::vector<std::uint8_t> receiver_secret(kem->length_shared_secret);

    // The receiver generates the key pair and shares the public key with the sender.
    ASSERT_EQ(OQS_KEM_keypair(kem.get(), public_key.data(), secret_key.data()), OQS_SUCCESS);

    // The sender keeps the shared secret and sends only the ciphertext back to the receiver.
    ASSERT_EQ(OQS_KEM_encaps(kem.get(), ciphertext.data(), sender_secret.data(), public_key.data()), OQS_SUCCESS);

    // The receiver must recover the same secret using the ciphertext and its own secret key.
    ASSERT_EQ(OQS_KEM_decaps(kem.get(), receiver_secret.data(), ciphertext.data(), secret_key.data()), OQS_SUCCESS);
    EXPECT_TRUE(sender_secret == receiver_secret);
}

INSTANTIATE_TEST_SUITE_P(Liboqs, MlKemTest, ::testing::Values("ML-KEM-512", "ML-KEM-768", "ML-KEM-1024"));

class MlDsaTest : public LiboqsTest
{
};

TEST_P(MlDsaTest, SignatureVerifiesOnlyForTheOriginalMessage)
{
    const std::unique_ptr<OQS_SIG, decltype(&OQS_SIG_free)> sig{OQS_SIG_new(GetParam()), OQS_SIG_free};
    ASSERT_NE(sig, nullptr);

    std::vector<std::uint8_t> public_key(sig->length_public_key);
    std::vector<std::uint8_t> secret_key(sig->length_secret_key);
    std::vector<std::uint8_t> signature(sig->length_signature);
    std::size_t signature_size{0U};
    std::array<std::uint8_t, 3> message{1U, 2U, 3U};

    ASSERT_EQ(OQS_SIG_keypair(sig.get(), public_key.data(), secret_key.data()), OQS_SUCCESS);
    ASSERT_EQ(
        OQS_SIG_sign(sig.get(), signature.data(), &signature_size, message.data(), message.size(), secret_key.data()),
        OQS_SUCCESS);

    // Verification uses the number of bytes written by the signer, which must fit in the allocated buffer.
    ASSERT_GT(signature_size, 0U);
    ASSERT_LE(signature_size, signature.size());

    const auto verify = [&]() {
        return OQS_SIG_verify(
            sig.get(), message.data(), message.size(), signature.data(), signature_size, public_key.data());
    };
    ASSERT_EQ(verify(), OQS_SUCCESS);

    // Keep the signature and public key fixed. The lambda reads the modified message by reference,
    // so flipping one bit isolates the effect of changing the signed data.
    message[0] ^= 1U;
    EXPECT_EQ(verify(), OQS_ERROR);
}

INSTANTIATE_TEST_SUITE_P(Liboqs, MlDsaTest, ::testing::Values("ML-DSA-44", "ML-DSA-65", "ML-DSA-87"));

}  // namespace
