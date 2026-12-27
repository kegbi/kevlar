#pragma once
#include "structs.hpp"
#include "util.hpp"
#include <Logger/Logger.h>
#include <Windows.h>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>
#include <vcruntime.h>

namespace symparser {
    struct sym_t {
    public:
        std::ptrdiff_t rva;
        std::string name;
    };

    namespace detail {
        std::filesystem::path get_cache_folder();
    }

    void SetOfflineMode(bool offline) noexcept;
    void SetCacheDir(std::string dir);
    void SetCustomPdbCacheDir(std::string dir);

    std::shared_ptr<const std::vector<sym_t>> download_symbols(const std::filesystem::path& img);
    std::optional<sym_t> find_symbol(const std::filesystem::path& img, std::string_view symbol);
    std::optional<sym_t> find_symbol(const std::filesystem::path& img, std::ptrdiff_t rva);
} // namespace symparser
