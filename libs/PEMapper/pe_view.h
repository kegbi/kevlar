#pragma once

#include <windows.h>
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>

namespace PEMapper {

// Lightweight, header-only, bounds-checked PE64/PE32 view for raw or mapped images.
class PEView {
public:
    const uint8_t* Base = nullptr;
    size_t Size = 0;
    bool IsMapped = false;
    bool IsPe64 = false;
    size_t NtOffset = 0;
    size_t OptionalOffset = 0;
    uint16_t OptionalSize = 0;
    uint16_t NumSections = 0;
    size_t SectionTableOffset = 0;
    const IMAGE_SECTION_HEADER* SectionsPtr = nullptr;
    const IMAGE_NT_HEADERS* NtHeaders = nullptr;
    uint64_t ImageBase = 0;
    uint32_t EntryPointRva = 0;
    uint32_t SizeOfImage = 0;
    uint32_t NumDataDirs = 0;
    const IMAGE_DATA_DIRECTORY* DataDirsPtr = nullptr;

    static bool TryParse(
        const uint8_t* Buffer,
        size_t BufferSize,
        PEView& Out,
        bool Mapped = false,
        const char** OutError = nullptr) noexcept
    {
        auto Fail = [&](const char* Msg) -> bool {
            if (OutError) *OutError = Msg;
            return false;
        };
        Out = {};
        if (!Buffer || BufferSize < sizeof(IMAGE_DOS_HEADER))
            return Fail("too_small");

        IMAGE_DOS_HEADER Dos{};
        std::memcpy(&Dos, Buffer, sizeof(Dos));
        if (Dos.e_magic != IMAGE_DOS_SIGNATURE || Dos.e_lfanew <= 0)
            return Fail("invalid_pe");

        const size_t NtOff = static_cast<size_t>(Dos.e_lfanew);
        if (NtOff > BufferSize || sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) > BufferSize - NtOff)
            return Fail("invalid_pe");

        DWORD Sig = 0;
        std::memcpy(&Sig, Buffer + NtOff, sizeof(Sig));
        if (Sig != IMAGE_NT_SIGNATURE)
            return Fail("invalid_pe");

        IMAGE_FILE_HEADER FileHdr{};
        std::memcpy(&FileHdr, Buffer + NtOff + sizeof(DWORD), sizeof(FileHdr));

        const size_t OptOff = NtOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
        const size_t OptSize = FileHdr.SizeOfOptionalHeader;
        if (OptOff > BufferSize || OptSize < sizeof(uint16_t) || OptSize > BufferSize - OptOff)
            return Fail("invalid_section_table");

        uint16_t Magic = 0;
        std::memcpy(&Magic, Buffer + OptOff, sizeof(Magic));

        if (Magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
            if (OptSize < offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory))
                return Fail("invalid_pe");
            if (sizeof(IMAGE_NT_HEADERS64) > BufferSize - NtOff)
                return Fail("invalid_pe");
            IMAGE_OPTIONAL_HEADER64 Opt64{};
            const size_t CopyLen = (std::min)(OptSize, sizeof(Opt64));
            std::memcpy(&Opt64, Buffer + OptOff, CopyLen);
            Out.IsPe64 = true;
            Out.ImageBase = Opt64.ImageBase;
            Out.EntryPointRva = Opt64.AddressOfEntryPoint;
            Out.SizeOfImage = Opt64.SizeOfImage;
            const size_t DirOff = OptOff + offsetof(IMAGE_OPTIONAL_HEADER64, DataDirectory);
            const size_t MaxDirs = (OptOff + OptSize > DirOff) ? ((OptOff + OptSize - DirOff) / sizeof(IMAGE_DATA_DIRECTORY)) : 0;
            Out.NumDataDirs = static_cast<uint32_t>((std::min)(static_cast<size_t>(Opt64.NumberOfRvaAndSizes), MaxDirs));
            Out.DataDirsPtr = (Out.NumDataDirs > 0)
                ? reinterpret_cast<const IMAGE_DATA_DIRECTORY*>(Buffer + DirOff)
                : nullptr;
        } else if (Magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
            if (OptSize < offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory))
                return Fail("invalid_pe");
            if (sizeof(IMAGE_NT_HEADERS32) > BufferSize - NtOff)
                return Fail("invalid_pe");
            IMAGE_OPTIONAL_HEADER32 Opt32{};
            const size_t CopyLen = (std::min)(OptSize, sizeof(Opt32));
            std::memcpy(&Opt32, Buffer + OptOff, CopyLen);
            Out.IsPe64 = false;
            Out.ImageBase = Opt32.ImageBase;
            Out.EntryPointRva = Opt32.AddressOfEntryPoint;
            Out.SizeOfImage = Opt32.SizeOfImage;
            const size_t DirOff = OptOff + offsetof(IMAGE_OPTIONAL_HEADER32, DataDirectory);
            const size_t MaxDirs = (OptOff + OptSize > DirOff) ? ((OptOff + OptSize - DirOff) / sizeof(IMAGE_DATA_DIRECTORY)) : 0;
            Out.NumDataDirs = static_cast<uint32_t>((std::min)(static_cast<size_t>(Opt32.NumberOfRvaAndSizes), MaxDirs));
            Out.DataDirsPtr = (Out.NumDataDirs > 0)
                ? reinterpret_cast<const IMAGE_DATA_DIRECTORY*>(Buffer + DirOff)
                : nullptr;
        } else {
            return Fail("not_pe64");
        }

        const size_t SecOff = OptOff + OptSize;
        const size_t NumSecs = FileHdr.NumberOfSections;
        if (SecOff > BufferSize || NumSecs > (BufferSize - SecOff) / sizeof(IMAGE_SECTION_HEADER))
            return Fail("invalid_section_table");

        Out.Base = Buffer;
        Out.Size = BufferSize;
        Out.IsMapped = Mapped;
        Out.NtOffset = NtOff;
        Out.OptionalOffset = OptOff;
        Out.OptionalSize = FileHdr.SizeOfOptionalHeader;
        Out.NumSections = FileHdr.NumberOfSections;
        Out.SectionTableOffset = SecOff;
        Out.SectionsPtr = (NumSecs > 0)
            ? reinterpret_cast<const IMAGE_SECTION_HEADER*>(Buffer + SecOff)
            : nullptr;
        Out.NtHeaders = reinterpret_cast<const IMAGE_NT_HEADERS*>(Buffer + NtOff);
        return true;
    }

    static bool TryParseMapped(const uint8_t* MappedBase, size_t HintSize, PEView& Out) noexcept {
        if (!MappedBase)
            return false;
        size_t EffectiveSize = HintSize;
        if (EffectiveSize == 0) {
            IMAGE_DOS_HEADER Dos{};
            std::memcpy(&Dos, MappedBase, sizeof(Dos));
            if (Dos.e_magic != IMAGE_DOS_SIGNATURE || Dos.e_lfanew <= 0)
                return false;
            const size_t NtOff = static_cast<size_t>(Dos.e_lfanew);
            DWORD Sig = 0;
            std::memcpy(&Sig, MappedBase + NtOff, sizeof(Sig));
            if (Sig != IMAGE_NT_SIGNATURE)
                return false;
            uint32_t SizeOfImg = 0;
            const size_t SizeOfImgOff = NtOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER) + 0x38;
            std::memcpy(&SizeOfImg, MappedBase + SizeOfImgOff, sizeof(SizeOfImg));
            if (SizeOfImg == 0)
                return false;
            EffectiveSize = SizeOfImg;
        }
        return TryParse(MappedBase, EffectiveSize, Out, true);
    }

    bool IsValidRange(size_t Offset, size_t Length) const noexcept {
        return Base && Offset <= Size && Length <= Size - Offset;
    }

    IMAGE_DATA_DIRECTORY DataDir(size_t Index) const noexcept {
        if (!DataDirsPtr || Index >= NumDataDirs)
            return {};
        IMAGE_DATA_DIRECTORY Dir{};
        std::memcpy(&Dir, &DataDirsPtr[Index], sizeof(Dir));
        return Dir;
    }

    bool RvaToFileOffset(uint32_t Rva, size_t& OutOffset) const noexcept {
        if (!Base)
            return false;
        if (IsMapped) {
            if (Rva >= Size)
                return false;
            OutOffset = Rva;
            return true;
        }
        for (uint16_t I = 0; I < NumSections; ++I) {
            const auto& Sec = SectionsPtr[I];
            const uint32_t SecVa = Sec.VirtualAddress;
            const uint32_t Span = (std::max)(Sec.Misc.VirtualSize, Sec.SizeOfRawData);
            if (Rva >= SecVa && static_cast<uint64_t>(Rva) < static_cast<uint64_t>(SecVa) + Span) {
                const uint32_t Delta = Rva - SecVa;
                if (Sec.SizeOfRawData > 0 && Delta < Sec.SizeOfRawData) {
                    const size_t FileOff = static_cast<size_t>(Sec.PointerToRawData) + Delta;
                    if (FileOff < Size) {
                        OutOffset = FileOff;
                        return true;
                    }
                }
                return false;
            }
        }
        if (Rva < SectionTableOffset && Rva < Size) {
            OutOffset = Rva;
            return true;
        }
        return false;
    }

    const uint8_t* PtrForRva(uint32_t Rva, size_t MinBytes = 1) const noexcept {
        size_t Off = 0;
        if (!RvaToFileOffset(Rva, Off))
            return nullptr;
        if (!IsValidRange(Off, MinBytes))
            return nullptr;
        return Base + Off;
    }
};

} // namespace PEMapper
