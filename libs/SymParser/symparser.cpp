#include "symparser.hpp"
#include <mutex>

// @note: @es3n1n: UrlDownloadToFileW
#include <urlmon.h>
#pragma comment(lib, "urlmon")

namespace symparser {
    namespace {
        struct CachedSymTable {
            std::shared_ptr<std::vector<sym_t>> symbols = std::make_shared<std::vector<sym_t>>();
            std::unordered_map<std::string, size_t> by_name;
            std::unordered_map<std::ptrdiff_t, size_t> by_rva;
        };

        std::recursive_mutex g_sym_mutex;
        bool g_offline_mode = true;
        std::string g_cache_dir = "pdb_cache\\";
        std::string g_custom_pdb_cache_dir;
        std::unordered_map<std::string, CachedSymTable> g_sym_cache;
    } // namespace

    void SetOfflineMode(bool offline) noexcept {
        std::lock_guard<std::recursive_mutex> guard(g_sym_mutex);
        if (g_offline_mode != offline) {
            g_offline_mode = offline;
            g_sym_cache.clear();
        }
    }
    void SetCacheDir(std::string dir) {
        std::lock_guard<std::recursive_mutex> guard(g_sym_mutex);
        if (!dir.empty() && dir.back() != '\\' && dir.back() != '/') dir.push_back('\\');
        if (g_cache_dir != dir) {
            g_cache_dir = std::move(dir);
            g_sym_cache.clear();
        }
    }
    void SetCustomPdbCacheDir(std::string dir) {
        std::lock_guard<std::recursive_mutex> guard(g_sym_mutex);
        if (g_custom_pdb_cache_dir != dir) {
            g_custom_pdb_cache_dir = std::move(dir);
            g_sym_cache.clear();
        }
    }

    namespace detail {
        std::filesystem::path get_cache_folder() {
            std::string cacheDirCopy;
            {
                std::lock_guard<std::recursive_mutex> lock(g_sym_mutex);
                cacheDirCopy = g_cache_dir;
            }
            std::filesystem::path ret = cacheDirCopy.empty() ? std::filesystem::path("pdb_cache\\") : std::filesystem::path(cacheDirCopy);
            std::error_code ec;
            if (!std::filesystem::exists(ret, ec))
                std::filesystem::create_directories(ret, ec);
            return ret;
        }
    } // namespace detail

    namespace {
        bool is_valid_msf_block_size(uint32_t block_size) noexcept {
            return block_size >= 512u && block_size <= 65536u && (block_size & (block_size - 1u)) == 0u;
        }

        std::vector<std::uint8_t> get_stream_directory(const uint8_t* pdb_raw, size_t pdb_size) {
            if (!pdb_raw || pdb_size < sizeof(structs::SuperBlock))
                return {};

            const auto super = reinterpret_cast<const structs::SuperBlock*>(pdb_raw);
            if (!super->is_magic_valid())
                return {};

            const uint32_t size = super->NumDirectoryBytes;
            const uint32_t block_size = super->BlockSize;
            if (!size || size > pdb_size || !is_valid_msf_block_size(block_size))
                return {};

            const uint64_t block_count = (static_cast<uint64_t>(size) + block_size - 1ULL) / block_size;
            if (!block_count || block_count * block_size > pdb_size)
                return {};

            const uint64_t map_offset = static_cast<uint64_t>(block_size) * static_cast<uint64_t>(super->BlockMapAddr);
            if (map_offset > pdb_size || block_count * sizeof(uint32_t) > pdb_size - map_offset)
                return {};

            const auto block_id_array = reinterpret_cast<const uint32_t*>(pdb_raw + map_offset);

            std::vector<std::uint8_t> stream_dir;
            stream_dir.reserve(static_cast<size_t>(block_count * block_size));
            for (uint64_t i = 0; i < block_count; ++i) {
                const uint64_t blk_offset = static_cast<uint64_t>(block_size) * static_cast<uint64_t>(block_id_array[i]);
                if (blk_offset > pdb_size || block_size > pdb_size - blk_offset)
                    return {};
                const uint8_t* block = pdb_raw + blk_offset;
                stream_dir.insert(stream_dir.end(), block, block + block_size);
            }

            stream_dir.resize(size);
            return stream_dir;
        }

        std::vector<std::uint8_t> read_stream(
            const uint8_t* pdb_raw,
            size_t pdb_size,
            const std::vector<std::uint8_t>& stream_dir,
            uint32_t block_size,
            uint32_t target_index)
        {
            if (stream_dir.size() < sizeof(uint32_t))
                return {};
            const auto* dir_words = reinterpret_cast<const uint32_t*>(stream_dir.data());
            const size_t total_words = stream_dir.size() / sizeof(uint32_t);
            const uint32_t stream_num = dir_words[0];
            if (stream_num > 65536u || static_cast<size_t>(stream_num) > total_words - 1u || target_index >= stream_num)
                return {};

            const uint32_t target_size = dir_words[1u + target_index];
            if (target_size == 0u || target_size == 0xFFFFFFFFu || target_size > pdb_size)
                return {};

            size_t word_cursor = 1u + static_cast<size_t>(stream_num);
            for (uint32_t i = 0; i < target_index; ++i) {
                const uint32_t sz = dir_words[1u + i];
                if (sz == 0u || sz == 0xFFFFFFFFu)
                    continue;
                if (sz > pdb_size)
                    return {};
                const uint64_t bc = (static_cast<uint64_t>(sz) + block_size - 1ULL) / block_size;
                if (bc > total_words - word_cursor)
                    return {};
                word_cursor += static_cast<size_t>(bc);
            }

            const uint64_t block_count = (static_cast<uint64_t>(target_size) + block_size - 1ULL) / block_size;
            if (block_count > total_words - word_cursor)
                return {};

            std::vector<std::uint8_t> out;
            out.reserve(static_cast<size_t>(block_count * block_size));
            for (uint64_t j = 0; j < block_count; ++j) {
                const uint32_t block_id = dir_words[word_cursor++];
                const uint64_t blk_offset = static_cast<uint64_t>(block_size) * static_cast<uint64_t>(block_id);
                if (blk_offset > pdb_size || block_size > pdb_size - blk_offset)
                    return {};
                const uint8_t* block = pdb_raw + blk_offset;
                out.insert(out.end(), block, block + block_size);
            }
            out.resize(target_size);
            return out;
        }

        std::vector<sym_t> parse_symbols(const uint8_t* pdb_buffer, size_t pdb_size, const uint8_t* image_buffer, size_t image_size) {
            if (!pdb_buffer || !image_buffer || image_size < sizeof(IMAGE_DOS_HEADER))
                return {};

            const auto dos_hdr = reinterpret_cast<const IMAGE_DOS_HEADER*>(image_buffer);
            if (dos_hdr->e_magic != IMAGE_DOS_SIGNATURE || dos_hdr->e_lfanew <= 0 ||
                static_cast<size_t>(dos_hdr->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > image_size)
                return {};

            const auto nt_hdrs = reinterpret_cast<const IMAGE_NT_HEADERS*>(image_buffer + dos_hdr->e_lfanew);
            if (nt_hdrs->Signature != IMAGE_NT_SIGNATURE)
                return {};

            const uint8_t* opt_start = reinterpret_cast<const uint8_t*>(&nt_hdrs->OptionalHeader);
            const size_t sec_offset = static_cast<size_t>(opt_start - image_buffer) + nt_hdrs->FileHeader.SizeOfOptionalHeader;
            const size_t num_sections = nt_hdrs->FileHeader.NumberOfSections;
            if (sec_offset > image_size || num_sections * sizeof(IMAGE_SECTION_HEADER) > image_size - sec_offset)
                return {};
            const auto sections = reinterpret_cast<const IMAGE_SECTION_HEADER*>(image_buffer + sec_offset);

            if (pdb_size < sizeof(structs::SuperBlock))
                return {};
            const auto super = reinterpret_cast<const structs::SuperBlock*>(pdb_buffer);
            if (!super->is_magic_valid() || !is_valid_msf_block_size(super->BlockSize))
                return {};
            const auto stream_dir = get_stream_directory(pdb_buffer, pdb_size);
            if (stream_dir.size() < sizeof(uint32_t))
                return {};

            const auto dbi_stream = read_stream(pdb_buffer, pdb_size, stream_dir, super->BlockSize, 3u);
            if (dbi_stream.size() < sizeof(structs::DBIHeader))
                return {};

            const auto dbi_header = reinterpret_cast<const structs::DBIHeader*>(dbi_stream.data());
            const uint16_t symbols_id = dbi_header->SymRecordStream;
            if (symbols_id == 0xFFFFu)
                return {};

            const auto raw_symbols = read_stream(pdb_buffer, pdb_size, stream_dir, super->BlockSize, symbols_id);
            if (raw_symbols.empty())
                return {};
            const uint8_t* it = raw_symbols.data();
            const uint8_t* const end = it + raw_symbols.size();

            std::vector<sym_t> symbols;
            while (static_cast<size_t>(end - it) >= 4u) {
                const uint16_t reclen = *reinterpret_cast<const uint16_t*>(it);
                const size_t advance = static_cast<size_t>(reclen) + 2u;
                if (reclen < 2u || advance > static_cast<size_t>(end - it))
                    break;

                const uint16_t rectyp = *reinterpret_cast<const uint16_t*>(it + 2u);
                if (rectyp == 0x110eu && advance > offsetof(structs::PUBSYM32, name)) {
                    const auto* curr = reinterpret_cast<const structs::PUBSYM32*>(it);
                    if (curr->seg >= 1u && static_cast<size_t>(curr->seg - 1u) < num_sections) {
                        const size_t max_name = advance - offsetof(structs::PUBSYM32, name);
                        const size_t name_len = strnlen(curr->name, max_name);
                        if (name_len > 0) {
                            const auto& section = sections[curr->seg - 1u];
                            const auto sym_rva = static_cast<std::ptrdiff_t>(section.VirtualAddress) + static_cast<std::ptrdiff_t>(curr->off);
                            symbols.push_back({ sym_rva, std::string(curr->name, name_len) });
                        }
                    }
                } else if ((rectyp == 0x110fu || rectyp == 0x1110u) && advance > offsetof(structs::PROCSYM32, name)) {
                    const auto* curr = reinterpret_cast<const structs::PROCSYM32*>(it);
                    if (curr->seg >= 1u && static_cast<size_t>(curr->seg - 1u) < num_sections) {
                        const size_t max_name = advance - offsetof(structs::PROCSYM32, name);
                        const size_t name_len = strnlen(curr->name, max_name);
                        if (name_len > 0) {
                            const auto& section = sections[curr->seg - 1u];
                            const auto sym_rva = static_cast<std::ptrdiff_t>(section.VirtualAddress) + static_cast<std::ptrdiff_t>(curr->off);
                            symbols.push_back({ sym_rva, std::string(curr->name, name_len) });
                        }
                    }
                } else if (rectyp == 0x110du && advance > offsetof(structs::DATASYM32, name)) {
                    const auto* curr = reinterpret_cast<const structs::DATASYM32*>(it);
                    if (curr->seg >= 1u && static_cast<size_t>(curr->seg - 1u) < num_sections) {
                        const size_t max_name = advance - offsetof(structs::DATASYM32, name);
                        const size_t name_len = strnlen(curr->name, max_name);
                        if (name_len > 0) {
                            const auto& section = sections[curr->seg - 1u];
                            const auto sym_rva = static_cast<std::ptrdiff_t>(section.VirtualAddress) + static_cast<std::ptrdiff_t>(curr->off);
                            symbols.push_back({ sym_rva, std::string(curr->name, name_len) });
                        }
                    }
                }

                it += advance;
            }

            return symbols;
        }

        structs::cv_pdb70_t* image_find_codeview(uint8_t* image, size_t image_size) noexcept {
            if (!image || image_size < sizeof(IMAGE_DOS_HEADER))
                return nullptr;
            const auto dos = reinterpret_cast<PIMAGE_DOS_HEADER>(image);
            if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew <= 0 ||
                static_cast<size_t>(dos->e_lfanew) + sizeof(IMAGE_NT_HEADERS) > image_size)
                return nullptr;
            const auto nt_hdrs = reinterpret_cast<PIMAGE_NT_HEADERS>(image + dos->e_lfanew);
            if (nt_hdrs->Signature != IMAGE_NT_SIGNATURE)
                return nullptr;

            const auto debug_dir_data = nt_hdrs->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG];
            if (!debug_dir_data.VirtualAddress || debug_dir_data.Size < sizeof(IMAGE_DEBUG_DIRECTORY))
                return nullptr;

            auto debug_dir = reinterpret_cast<PIMAGE_DEBUG_DIRECTORY>(
                util::get_ptr_for_rva_bounded(debug_dir_data.VirtualAddress, nt_hdrs, image, image_size));
            if (!debug_dir)
                return nullptr;

            const size_t entry_count = debug_dir_data.Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            const uint8_t* image_end = image + image_size;
            for (size_t i = 0; i < entry_count; ++i) {
                const uint8_t* entry_bytes = reinterpret_cast<const uint8_t*>(&debug_dir[i]);
                if (entry_bytes < image || entry_bytes + sizeof(IMAGE_DEBUG_DIRECTORY) > image_end)
                    break;
                if (debug_dir[i].Type != IMAGE_DEBUG_TYPE_CODEVIEW)
                    continue;
                if (!debug_dir[i].PointerToRawData ||
                    static_cast<size_t>(debug_dir[i].PointerToRawData) + sizeof(structs::cv_pdb70_t) > image_size)
                    continue;
                auto* cv = reinterpret_cast<structs::cv_pdb70_t*>(image + debug_dir[i].PointerToRawData);
                if (static_cast<uint32_t>(cv->signature) != 0x53445352u) // 'SDSR'
                    continue;
                const size_t name_off = static_cast<size_t>(reinterpret_cast<const uint8_t*>(cv->pdb_name) - image);
                const size_t max_avail = image_size - name_off;
                const size_t bound = (debug_dir[i].SizeOfData > offsetof(structs::cv_pdb70_t, pdb_name) &&
                                      debug_dir[i].SizeOfData - offsetof(structs::cv_pdb70_t, pdb_name) < max_avail)
                    ? (debug_dir[i].SizeOfData - offsetof(structs::cv_pdb70_t, pdb_name))
                    : max_avail;
                if (!memchr(cv->pdb_name, '\0', bound))
                    continue;
                return cv;
            }

            return nullptr;
        }

        std::string extract_pdb_filename(const char* raw_name) noexcept {
            if (!raw_name) return {};
            const char* last_bs = strrchr(raw_name, '\\');
            const char* last_fs = strrchr(raw_name, '/');
            const char* base = raw_name;
            if (last_bs && last_fs) base = (last_bs > last_fs ? last_bs : last_fs) + 1;
            else if (last_bs) base = last_bs + 1;
            else if (last_fs) base = last_fs + 1;
            return std::string(base);
        }

        bool has_pdb_extension_icase(const char* raw_name) noexcept {
            std::string base = extract_pdb_filename(raw_name);
            for (char& c : base) c = (char)tolower((unsigned char)c);
            return base.size() >= 4 && base.find(".pdb") != std::string::npos;
        }

        std::wstring codeview_to_pdbpath(structs::cv_pdb70_t* codeview) noexcept {
            const std::wstring base_w = util::str_to_wstr(extract_pdb_filename(codeview->pdb_name));
            std::wstringstream pdbpath;
            pdbpath << base_w << L"\\";

            pdbpath << std::setfill(L'0') << std::setw(8) << std::hex << codeview->guid.dword
                    << std::setw(4) << std::hex << codeview->guid.word[0]
                    << std::setw(4) << std::hex << codeview->guid.word[1];

            for (const auto i : codeview->guid.byte)
                pdbpath << std::setw(2) << std::hex << +i;

            pdbpath << std::setw(0) << std::hex << codeview->age << L"\\" << base_w;

            return pdbpath.str();
        }

        std::optional<std::filesystem::path> cache_pdb(structs::cv_pdb70_t* codeview) noexcept {
            namespace fs = std::filesystem;

            if (!codeview)
                return {};

            const auto pdbpath = codeview_to_pdbpath(codeview);

            auto pdb_dir = detail::get_cache_folder();

            const auto local_pdbpath = pdb_dir.wstring() + pdbpath;
            std::error_code fs_ec;

            if (fs::exists(local_pdbpath, fs_ec)) {
                return local_pdbpath;
            }
            if ((strchr(codeview->pdb_name, '\\') || strchr(codeview->pdb_name, '/')) &&
                fs::exists(fs::path(codeview->pdb_name), fs_ec)) {
                return fs::path(codeview->pdb_name);
            }

            if (!g_custom_pdb_cache_dir.empty()) {
                std::wstring custom_base = util::str_to_wstr(g_custom_pdb_cache_dir);
                if (!custom_base.empty() && custom_base.back() != L'\\' && custom_base.back() != L'/')
                    custom_base.push_back(L'\\');
                const auto custom_pdb = custom_base + pdbpath;
                if (fs::exists(custom_pdb, fs_ec)) {
                    return custom_pdb;
                }
            }

            {
                wchar_t ntSymEnv[4096]{};
                DWORD envLen = GetEnvironmentVariableW(L"_NT_SYMBOL_PATH", ntSymEnv, 4096);
                if (envLen > 0 && envLen < 4096) {
                    std::wstring envStr(ntSymEnv, envLen);
                    size_t start = 0;
                    while (start <= envStr.size()) {
                        size_t semi = envStr.find(L';', start);
                        std::wstring token = (semi == std::wstring::npos)
                            ? envStr.substr(start)
                            : envStr.substr(start, semi - start);
                        if (!token.empty()) {
                            auto checkLocalDir = [&](std::wstring dir) -> std::optional<fs::path> {
                                if (dir.empty()) return {};
                                if (_wcsnicmp(dir.c_str(), L"http://", 7) == 0 ||
                                    _wcsnicmp(dir.c_str(), L"https://", 8) == 0 ||
                                    _wcsicmp(dir.c_str(), L"srv") == 0 ||
                                    _wcsicmp(dir.c_str(), L"cache") == 0 ||
                                    _wcsicmp(dir.c_str(), L"symsrv") == 0) {
                                    return {};
                                }
                                if (dir.back() != L'\\' && dir.back() != L'/')
                                    dir.push_back(L'\\');
                                auto cand = dir + pdbpath;
                                std::error_code ec;
                                if (fs::exists(cand, ec)) return cand;
                                return {};
                            };
                            if (token.find(L'*') != std::wstring::npos) {
                                size_t p0 = 0;
                                while (p0 <= token.size()) {
                                    size_t star = token.find(L'*', p0);
                                    std::wstring part = (star == std::wstring::npos)
                                        ? token.substr(p0)
                                        : token.substr(p0, star - p0);
                                    if (auto hit = checkLocalDir(part))
                                        return hit;
                                    if (star == std::wstring::npos) break;
                                    p0 = star + 1;
                                }
                            } else {
                                if (auto hit = checkLocalDir(token))
                                    return hit;
                            }
                        }
                        if (semi == std::wstring::npos) break;
                        start = semi + 1;
                    }
                }
            }

            {
                wchar_t sysRoot[MAX_PATH]{};
                DWORD srLen = GetEnvironmentVariableW(L"SystemRoot", sysRoot, MAX_PATH);
                std::wstring base = (srLen > 0 && srLen < MAX_PATH) ? std::wstring(sysRoot, srLen) : L"C:\\Windows";
                if (!base.empty() && base.back() != L'\\') base.push_back(L'\\');
                std::error_code ec;
                const auto sys_pdb = base + L"Symbols\\" + pdbpath;
                if (fs::exists(sys_pdb, ec)) {
                    return sys_pdb;
                }
                const auto root_pdb = std::wstring(L"C:\\Symbols\\") + pdbpath;
                if (fs::exists(root_pdb, ec)) {
                    return root_pdb;
                }
            }

            if (g_offline_mode) {
                Logger::Log("{YEL}symparser: [OFFLINE] Skipping download for %s{RESET}\n", codeview->pdb_name);
                return {};
            }

            std::string PdbName = extract_pdb_filename(codeview->pdb_name);
            std::string PdbNameLower = PdbName;
            for (auto& C : PdbNameLower) C = (char)tolower((unsigned char)C);
            static const char* KnownPdbs[] = {
                "ntkrnlmp.pdb", "ntoskrnl.pdb", "hal.pdb", "kd.pdb", "fltmgr.pdb",
                "ci.pdb", "cng.pdb", "ndis.pdb", "netio.pdb", "ntdll.pdb", "hidparse.pdb",
                "tcpip.pdb", "fwpkclnt.pdb", "wdf01000.pdb", "wdfldr.pdb", "clfs.pdb"
            };
            bool IsKnownPdb = false;
            for (auto& K : KnownPdbs) {
                if (PdbNameLower == K) { IsKnownPdb = true; break; }
            }
            if (!IsKnownPdb) {
                Logger::Log("{YEL}symparser: Skipping download of non-Microsoft PDB: %s{RESET}\n", codeview->pdb_name);
                return {};
            }

            auto last_sep = local_pdbpath.find_last_of(L"\\/");
            if (last_sep != std::wstring::npos) {
                fs::create_directories(local_pdbpath.substr(0, last_sep), fs_ec);
            }

            Logger::Log("{CYN}symparser: Downloading %s{RESET}\n", codeview->pdb_name);

            const std::wstring sym_url = L"https://msdl.microsoft.com/download/symbols/" + pdbpath;
            const auto download_stat = URLDownloadToFileW(nullptr, sym_url.c_str(), local_pdbpath.c_str(), 0, nullptr);

            if (download_stat != S_OK) {
                Logger::Log("{YEL}symparser: Download failed for %s (hr=0x%08lx){RESET}\n",
                    codeview->pdb_name, static_cast<unsigned long>(download_stat));
                return {};
            }

            if (fs::exists(local_pdbpath, fs_ec))
                return local_pdbpath;

            return {};
        }
        const CachedSymTable& ensure_cached_table_locked(const std::filesystem::path& img) {
            auto img_path_str = img.string();

            auto cached_it = g_sym_cache.find(img_path_str);
            if (cached_it != g_sym_cache.end())
                return cached_it->second;

            auto& table = g_sym_cache[img_path_str];
            table.symbols = std::make_shared<std::vector<sym_t>>();

            auto image = util::read_file(img);
            if (image.empty())
                return table;

            const auto codeview = image_find_codeview(image.data(), image.size());
            if (!codeview || !has_pdb_extension_icase(codeview->pdb_name))
                return table;
            const auto pdb_path = cache_pdb(codeview);
            if (!pdb_path) {
                Logger::Log("{YEL}symparser: No PDB available for %s, continuing without symbols{RESET}\n", img_path_str.c_str());
                return table;
            }

            auto pdb = util::read_file(*pdb_path);
            auto parsed = parse_symbols(pdb.data(), pdb.size(), image.data(), image.size());

            table.by_name.reserve(parsed.size());
            table.by_rva.reserve(parsed.size());
            for (size_t i = 0; i < parsed.size(); ++i) {
                table.by_name.try_emplace(parsed[i].name, i);
                table.by_rva.try_emplace(parsed[i].rva, i);
            }
            *table.symbols = std::move(parsed);
            return table;
        }
    } // namespace

    std::shared_ptr<const std::vector<sym_t>> download_symbols(const std::filesystem::path& img) {
        std::lock_guard<std::recursive_mutex> guard(g_sym_mutex);
        return ensure_cached_table_locked(img).symbols;
    }

    std::optional<sym_t> find_symbol(const std::filesystem::path& img, std::string_view symbol) {
        std::lock_guard<std::recursive_mutex> guard(g_sym_mutex);
        const auto& table = ensure_cached_table_locked(img);
        if (!table.symbols || table.symbols->empty())
            return {};

        const auto hit = table.by_name.find(std::string(symbol));
        if (hit != table.by_name.end() && hit->second < table.symbols->size()) {
            return (*table.symbols)[hit->second];
        }

        return {};
    }

    std::optional<sym_t> find_symbol(const std::filesystem::path& img, std::ptrdiff_t rva) {
        std::lock_guard<std::recursive_mutex> guard(g_sym_mutex);
        const auto& table = ensure_cached_table_locked(img);
        if (!table.symbols || table.symbols->empty())
            return {};

        const auto hit = table.by_rva.find(rva);
        if (hit != table.by_rva.end() && hit->second < table.symbols->size()) {
            return (*table.symbols)[hit->second];
        }

        return {};
    }
} // namespace symparser
