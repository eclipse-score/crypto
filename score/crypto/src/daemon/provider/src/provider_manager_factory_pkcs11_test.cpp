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

#include "score/crypto/src/daemon/provider/provider_manager_factory.hpp"

#include "score/crypto/src/daemon/config/crypto_config_generated.h"

#include <atomic>
#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <system_error>
#include <vector>

#include <gtest/gtest.h>

namespace score::crypto::daemon::provider
{
namespace
{
namespace schema = score::crypto::daemon::config::keyslot;

class ScopedEnvironmentVariable final
{
  public:
    ScopedEnvironmentVariable(const char* name, const std::string& value) : m_name{name}
    {
        if (const auto* current_value = std::getenv(name); current_value != nullptr)
        {
            m_previous_value = current_value;
        }
        EXPECT_EQ(::setenv(name, value.c_str(), 1), 0);
    }

    ~ScopedEnvironmentVariable()
    {
        if (m_previous_value.has_value())
        {
            (void)::setenv(m_name.c_str(), m_previous_value->c_str(), 1);
        }
        else
        {
            (void)::unsetenv(m_name.c_str());
        }
    }

    ScopedEnvironmentVariable(const ScopedEnvironmentVariable&) = delete;
    ScopedEnvironmentVariable& operator=(const ScopedEnvironmentVariable&) = delete;
    ScopedEnvironmentVariable(ScopedEnvironmentVariable&&) = delete;
    ScopedEnvironmentVariable& operator=(ScopedEnvironmentVariable&&) = delete;

  private:
    std::string m_name;
    std::optional<std::string> m_previous_value;
};

class TemporaryCommonConfig final
{
  public:
    TemporaryCommonConfig()
    {
        static std::atomic<std::uint64_t> sequence{0U};
        m_path = std::filesystem::temp_directory_path() /
                 ("crypto_provider_manager_config_" + std::to_string(sequence.fetch_add(1U)) + ".bin");
        const auto missing_pkcs11_config = m_path.string() + ".pkcs11.missing";

        flatbuffers::FlatBufferBuilder builder;
        std::vector<flatbuffers::Offset<schema::BackendConfigReference>> entries;
        entries.push_back(schema::CreateBackendConfigReferenceDirect(builder, "pkcs11", missing_pkcs11_config.c_str()));
        const auto backend_config = schema::CreateBackendConfigSectionDirect(builder, &entries);
        const auto root = schema::CreateCryptoConfig(builder, 0, 0, backend_config);
        schema::FinishCryptoConfigBuffer(builder, root);

        std::ofstream output{m_path, std::ios::binary};
        output.write(reinterpret_cast<const char*>(builder.GetBufferPointer()),
                     static_cast<std::streamsize>(builder.GetSize()));
    }

    ~TemporaryCommonConfig()
    {
        std::error_code error;
        std::filesystem::remove(m_path, error);
    }

    TemporaryCommonConfig(const TemporaryCommonConfig&) = delete;
    TemporaryCommonConfig& operator=(const TemporaryCommonConfig&) = delete;
    TemporaryCommonConfig(TemporaryCommonConfig&&) = delete;
    TemporaryCommonConfig& operator=(TemporaryCommonConfig&&) = delete;

    [[nodiscard]] const std::filesystem::path& Path() const noexcept
    {
        return m_path;
    }

  private:
    std::filesystem::path m_path;
};

TEST(ProviderManagerFactoryPkcs11Test, RejectsInvalidExplicitPkcs11Configuration)
{
    TemporaryCommonConfig common_config;
    ScopedEnvironmentVariable config_path{config::CRYPTO_CONFIG_FILE_ENV.data(), common_config.Path().string()};
    config::Config config;
    ASSERT_TRUE(config.ParseConfig());

    const auto result = ProviderManagerFactory::Create(config);

    ASSERT_FALSE(result.has_value());
    EXPECT_EQ(result.error(), common::DaemonErrorCode::kResourceNotAllocated);
}

}  // namespace
}  // namespace score::crypto::daemon::provider
