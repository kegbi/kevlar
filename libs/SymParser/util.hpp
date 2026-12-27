#pragma once
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace util {
    inline std::vector<uint8_t> read_file(const std::filesystem::path& path) {
        std::fstream f(path, std::ios::in | std::ios::binary);
        if (!f)
            return {};

        f.seekg(0, f.end);
        const auto f_size = f.tellg();
        if (f_size <= 0)
            return {};
        f.seekg(0, f.beg);

        std::vector<uint8_t> buffer(static_cast<size_t>(f_size));
        f.read(reinterpret_cast<char*>(buffer.data()), static_cast<std::streamsize>(buffer.size()));

        return buffer;
    }

    __forceinline std::wstring str_to_wstr(const std::string_view data) noexcept {
        if (data.empty())
            return {};

        std::wstring out;
        out.resize(data.size());

        for (size_t i = 0; i < data.size(); ++i)
            out[i] = static_cast<wchar_t>(static_cast<unsigned char>(data[i]));
        return out;
    }

    template <class T>
    __declspec(noinline) inline PIMAGE_SECTION_HEADER get_enclosing_section_header_bounded(
        DWORD rva, T* pNTHeader, const uint8_t* imageBase, size_t imageSize) {
        const uint8_t* firstSecBytes = reinterpret_cast<const uint8_t*>(IMAGE_FIRST_SECTION(pNTHeader));
        const uint8_t* imageEnd = imageBase + imageSize;
        if (firstSecBytes < imageBase || firstSecBytes > imageEnd)
            return nullptr;
        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(pNTHeader);
        for (unsigned i = 0; i < pNTHeader->FileHeader.NumberOfSections; i++, section++) {
            const uint8_t* secEndBytes = reinterpret_cast<const uint8_t*>(section + 1);
            if (secEndBytes > imageEnd)
                break;
            uint64_t size = section->Misc.VirtualSize ? section->Misc.VirtualSize : section->SizeOfRawData;
            uint64_t secVa = section->VirtualAddress;
            if ((uint64_t)rva >= secVa && (uint64_t)rva < secVa + size)
                return section;
        }
        return nullptr;
    }

    template <class T>
    __declspec(noinline) inline LPVOID get_ptr_for_rva_bounded(DWORD rva, T* pNTHeader, PBYTE imageBase, size_t imageSize) {
        PIMAGE_SECTION_HEADER pSectionHdr = get_enclosing_section_header_bounded(rva, pNTHeader, imageBase, imageSize);
        if (!pSectionHdr || rva < pSectionHdr->VirtualAddress || pSectionHdr->SizeOfRawData == 0)
            return nullptr;

        uint64_t off_in_sec = static_cast<uint64_t>(rva - pSectionHdr->VirtualAddress);
        if (off_in_sec >= pSectionHdr->SizeOfRawData)
            return nullptr;
        uint64_t raw_off = static_cast<uint64_t>(pSectionHdr->PointerToRawData) + off_in_sec;
        if (raw_off >= imageSize)
            return nullptr;
        return reinterpret_cast<PVOID>(imageBase + raw_off);
    }

    // @credits: https://stackoverflow.com/a/4524873
    template <class T>
    __declspec(noinline) inline PIMAGE_SECTION_HEADER get_enclosing_section_header(DWORD rva, T* pNTHeader) {
        PIMAGE_SECTION_HEADER section = IMAGE_FIRST_SECTION(pNTHeader);
        unsigned i;

        for (i = 0; i < pNTHeader->FileHeader.NumberOfSections; i++, section++) {
            DWORD size = section->Misc.VirtualSize;
            if (0 == size)
                size = section->SizeOfRawData;

            if ((rva >= section->VirtualAddress) && (rva < (section->VirtualAddress + size)))
                return section;
        }

        return 0;
    }

    // @credits: https://stackoverflow.com/a/4524873
    template <class T>
    __declspec(noinline) inline LPVOID get_ptr_for_rva(DWORD rva, T* pNTHeader, PBYTE imageBase) {
        PIMAGE_SECTION_HEADER pSectionHdr = get_enclosing_section_header(rva, pNTHeader);
        if (!pSectionHdr || rva < pSectionHdr->VirtualAddress)
            return nullptr;

        uint64_t off_in_sec = static_cast<uint64_t>(rva - pSectionHdr->VirtualAddress);
        if (pSectionHdr->SizeOfRawData > 0 && off_in_sec >= pSectionHdr->SizeOfRawData)
            return nullptr;

        return reinterpret_cast<PVOID>(imageBase + static_cast<uint64_t>(pSectionHdr->PointerToRawData) + off_in_sec);
    }
} // namespace util
