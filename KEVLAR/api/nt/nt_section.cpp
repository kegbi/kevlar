#include "nt_memory.h"
#include "api/mm/mm_pool.h"
#include "api/ob/ob_directory.h"
#include "api/ps/ps_process.h"
#include "core/loader/kernel_structs.h"
#include "core/memory/guest_page_tables.h"
#include "core/registry/virtual_fs.h"
#include <PEMapper/pefile.h>
#include <cwctype>
#include <malloc.h>
#include <memory>
#include <set>
#include <string>
#include <unordered_map>


struct ImageSectionProtSpan {
    uint64_t RvaStart = 0;
    uint64_t RvaEnd = 0;
    ULONG Protect = PAGE_READONLY;
};

struct SectionSharedBacking {
    void* HostBuf = nullptr;
    uint64_t Capacity = 0;

    ~SectionSharedBacking() {
        if (HostBuf) {
            _aligned_free(HostBuf);
            HostBuf = nullptr;
        }
    }
};

struct SectionHandleMeta {
    uint64_t MaxSize = 0;
    HANDLE BackingFile = nullptr;
    std::shared_ptr<SectionSharedBacking> Backing;
    std::wstring NameKey;
    std::wstring DisplayName;
    bool ReadOnly = false;
    bool IsPhysicalMemory = false;
    bool IsImageSection = false;
    std::wstring ImagePath;
    uint64_t PreferredBase = 0;
    std::vector<ImageSectionProtSpan> SectionProtections;
};

struct NamedSectionRecord {
    uint64_t MaxSize = 0;
    std::shared_ptr<SectionSharedBacking> Backing;
    std::wstring DisplayName;
    bool ReadOnly = false;
    bool IsImageSection = false;
    std::wstring ImagePath;
    uint64_t PreferredBase = 0;
    std::vector<ImageSectionProtSpan> SectionProtections;
};

struct MappedSectionViewEntry {
    uint64_t BasePageVa = 0;
    uint64_t MappedSize = 0;
    uint64_t OwnerProcUc = 0;
    std::shared_ptr<SectionSharedBacking> Backing;
    std::wstring ImagePath;
    bool IsPhysAlias = false;
    bool IsImageView = false;
};

static std::mutex SectionHandleMutex;
static std::unordered_map<uint64_t, SectionHandleMeta> SectionHandleMap;
static std::unordered_map<std::wstring, NamedSectionRecord> NamedSectionMap;
static std::unordered_map<uint64_t, uint64_t> GuestObjToSectionHandle;
static std::unordered_map<uint64_t, MappedSectionViewEntry> MappedSectionViews;
static uint64_t SectionHandleCounter = 0xBEEF0001;

static std::wstring NormalizeSectionNameKey(const wchar_t* Name) {
    if (!Name || !Name[0]) return L"";
    std::wstring Key(Name);
    for (wchar_t& C : Key) C = (wchar_t)towlower(C);
    return Key;
}

static std::shared_ptr<SectionSharedBacking> CreateSectionBacking(uint64_t MaxSize, HANDLE BackingFile) {
    constexpr uint64_t kMaxSectionBackingBytes = 0x10000000ULL; // 256 MB cap
    uint64_t EffMax = (MaxSize > 0) ? MaxSize : 0x10000ULL;
    if (EffMax > kMaxSectionBackingBytes)
        EffMax = kMaxSectionBackingBytes;
    uint64_t Cap = PAGE_ALIGN_UP(EffMax);
    auto Backing = std::make_shared<SectionSharedBacking>();
    Backing->HostBuf = _aligned_malloc((size_t)Cap, 0x1000);
    if (!Backing->HostBuf)
        return nullptr;
    memset(Backing->HostBuf, 0, (size_t)Cap);
    Backing->Capacity = Cap;

    if (BackingFile && BackingFile != INVALID_HANDLE_VALUE &&
        ((uint64_t)(uintptr_t)BackingFile < 0xFFFF000000000000ULL)) {
        uint64_t Remaining = (MaxSize > 0 && MaxSize < Cap) ? MaxSize : Cap;
        uint64_t Cursor = 0;
        while (Remaining > 0) {
            OVERLAPPED Ov = {};
            Ov.Offset = (DWORD)(Cursor & 0xFFFFFFFFULL);
            Ov.OffsetHigh = (DWORD)(Cursor >> 32);
            DWORD Chunk = (Remaining > 0x4000000ULL) ? 0x4000000u : (DWORD)Remaining;
            DWORD BytesRead = 0;
            if (!ReadFile(BackingFile, (uint8_t*)Backing->HostBuf + Cursor, Chunk, &BytesRead, &Ov) || BytesRead == 0)
                break;
            Cursor += BytesRead;
            if (BytesRead < Chunk || Remaining <= BytesRead)
                break;
            Remaining -= BytesRead;
        }
    }
    return Backing;
}

static std::wstring QueryNtPathForBackingFile(HANDLE FileHandle) {
    if (!FileHandle || FileHandle == INVALID_HANDLE_VALUE || (uint64_t)(uintptr_t)FileHandle >= 0xFFFF000000000000ULL)
        return L"";
    wchar_t Buf[1024] = {};
    DWORD Len = GetFinalPathNameByHandleW(FileHandle, Buf, 1020, 0);
    if (Len == 0 || Len >= 1020) return L"";
    std::wstring DosP(Buf, Len);
    if (DosP.rfind(L"\\\\?\\", 0) == 0) DosP = DosP.substr(4);
    if (DosP.size() >= 2 && DosP[1] == L':')
        return L"\\Device\\HarddiskVolume3" + DosP.substr(2);
    return DosP;
}

static ULONG SectionCharsToNtProtect(DWORD Chars) {
    bool Exec = (Chars & IMAGE_SCN_MEM_EXECUTE) != 0;
    bool Read = (Chars & IMAGE_SCN_MEM_READ) != 0;
    bool Write = (Chars & IMAGE_SCN_MEM_WRITE) != 0;
    if (Exec) return Write ? PAGE_EXECUTE_READWRITE : (Read ? PAGE_EXECUTE_READ : PAGE_EXECUTE);
    if (Write) return PAGE_READWRITE;
    return Read ? PAGE_READONLY : PAGE_NOACCESS;
}

static NTSTATUS BuildPe64ImageBacking(
    HANDLE BackingFile,
    std::shared_ptr<SectionSharedBacking>& OutBacking,
    uint64_t& OutImageSize,
    uint64_t& OutPreferredBase,
    std::vector<ImageSectionProtSpan>& OutProts)
{
    OutBacking.reset();
    OutImageSize = 0;
    OutPreferredBase = 0;
    OutProts.clear();
    if (!BackingFile || BackingFile == INVALID_HANDLE_VALUE || (uint64_t)(uintptr_t)BackingFile >= 0xFFFF000000000000ULL)
        return (NTSTATUS)0xC000007BL; // STATUS_INVALID_IMAGE_FORMAT

    LARGE_INTEGER FileSz = {};
    if (!GetFileSizeEx(BackingFile, &FileSz) || FileSz.QuadPart < (LONGLONG)sizeof(IMAGE_DOS_HEADER) || FileSz.QuadPart > 0x10000000LL)
        return (NTSTATUS)0xC000007BL;

    std::vector<uint8_t> Raw((size_t)FileSz.QuadPart, 0);
    uint64_t ReadTotal = 0;
    while (ReadTotal < Raw.size()) {
        OVERLAPPED Ov = {};
        Ov.Offset = (DWORD)(ReadTotal & 0xFFFFFFFFULL);
        Ov.OffsetHigh = (DWORD)(ReadTotal >> 32);
        DWORD Chunk = (DWORD)((Raw.size() - ReadTotal > 0x4000000ULL) ? 0x4000000ULL : (Raw.size() - ReadTotal));
        DWORD Got = 0;
        if (!ReadFile(BackingFile, Raw.data() + ReadTotal, Chunk, &Got, &Ov) || Got == 0)
            break;
        ReadTotal += Got;
    }
    if (ReadTotal < sizeof(IMAGE_DOS_HEADER))
        return (NTSTATUS)0xC000007BL;

    const auto* Dos = (const IMAGE_DOS_HEADER*)Raw.data();
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > ReadTotal)
        return (NTSTATUS)0xC000007BL;

    const auto* Nt = (const IMAGE_NT_HEADERS64*)(Raw.data() + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC)
        return (NTSTATUS)0xC000007BL;

    const uint64_t ImgSize = PAGE_ALIGN_UP(Nt->OptionalHeader.SizeOfImage);
    if (ImgSize == 0 || ImgSize > 0x10000000ULL)
        return (NTSTATUS)0xC000007BL;

    const uint64_t SecTableOff = (uint64_t)Dos->e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + Nt->FileHeader.SizeOfOptionalHeader;
    const uint64_t SecCount = Nt->FileHeader.NumberOfSections;
    if (SecTableOff + SecCount * sizeof(IMAGE_SECTION_HEADER) > ReadTotal)
        return (NTSTATUS)0xC000007BL;

    auto Backing = std::make_shared<SectionSharedBacking>();
    Backing->HostBuf = _aligned_malloc((size_t)ImgSize, 0x1000);
    if (!Backing->HostBuf) return STATUS_NO_MEMORY;
    memset(Backing->HostBuf, 0, (size_t)ImgSize);
    Backing->Capacity = ImgSize;

    uint64_t HdrCopy = Nt->OptionalHeader.SizeOfHeaders;
    if (HdrCopy > ReadTotal) HdrCopy = ReadTotal;
    if (HdrCopy > ImgSize) HdrCopy = ImgSize;
    if (HdrCopy > 0) memcpy(Backing->HostBuf, Raw.data(), (size_t)HdrCopy);
    OutProts.push_back({ 0, PAGE_ALIGN_UP(HdrCopy ? HdrCopy : 0x1000ULL), PAGE_READONLY });

    const auto* Secs = (const IMAGE_SECTION_HEADER*)(Raw.data() + SecTableOff);
    for (uint64_t I = 0; I < SecCount; ++I) {
        uint64_t Va = Secs[I].VirtualAddress;
        uint64_t VSize = Secs[I].Misc.VirtualSize ? Secs[I].Misc.VirtualSize : Secs[I].SizeOfRawData;
        if (Va >= ImgSize) continue;
        uint64_t SpanEnd = PAGE_ALIGN_UP(Va + VSize);
        if (SpanEnd > ImgSize) SpanEnd = ImgSize;
        if (Secs[I].SizeOfRawData > 0 && Secs[I].PointerToRawData < ReadTotal) {
            uint64_t RawAvail = ReadTotal - Secs[I].PointerToRawData;
            uint64_t CopyLen = Secs[I].SizeOfRawData;
            if (CopyLen > RawAvail) CopyLen = RawAvail;
            if (Va + CopyLen > ImgSize) CopyLen = ImgSize - Va;
            if (CopyLen > 0) memcpy((uint8_t*)Backing->HostBuf + Va, Raw.data() + Secs[I].PointerToRawData, (size_t)CopyLen);
        }
        if (SpanEnd > Va) {
            OutProts.push_back({ Va & ~0xFFFULL, SpanEnd, SectionCharsToNtProtect(Secs[I].Characteristics) });
        }
    }

    OutBacking = std::move(Backing);
    OutImageSize = ImgSize;
    OutPreferredBase = Nt->OptionalHeader.ImageBase;
    return STATUS_SUCCESS;
}

NTSTATUS SectionHandleManager::CreateSection(
    uint64_t MaxSize,
    HANDLE BackingFile,
    const wchar_t* OptionalName,
    bool ReadOnly,
    ULONG AllocationAttributes,
    const wchar_t* FileNtPath,
    HANDLE& OutHandle)
{
    OutHandle = nullptr;
    constexpr ULONG kSecImage = 0x01000000u;
    constexpr ULONG kSecImageNoExec = 0x11000000u;
    const bool IsImage = ((AllocationAttributes & kSecImage) != 0) || ((AllocationAttributes & kSecImageNoExec) == kSecImageNoExec);

    std::shared_ptr<SectionSharedBacking> Backing;
    uint64_t EffMax = (MaxSize > 0) ? MaxSize : 0x10000ULL;
    uint64_t PrefBase = 0;
    std::vector<ImageSectionProtSpan> SecProts;
    std::wstring ImgPath = (FileNtPath && FileNtPath[0]) ? std::wstring(FileNtPath) : QueryNtPathForBackingFile(BackingFile);

    if (IsImage) {
        NTSTATUS ImgSt = BuildPe64ImageBacking(BackingFile, Backing, EffMax, PrefBase, SecProts);
        if (ImgSt < 0) return ImgSt;
        ReadOnly = true;
    } else {
        Backing = CreateSectionBacking(EffMax, BackingFile);
        if (!Backing) return STATUS_NO_MEMORY;
    }

    std::wstring NameKey = NormalizeSectionNameKey(OptionalName);
    std::wstring DispName = (OptionalName && OptionalName[0]) ? std::wstring(OptionalName) : L"";
    if (ImgPath.empty() && !DispName.empty()) ImgPath = DispName;

    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    uint64_t Handle = SectionHandleCounter++;
    if (!NameKey.empty()) {
        NamedSectionMap[NameKey] = NamedSectionRecord{ EffMax, Backing, DispName, ReadOnly, IsImage, ImgPath, PrefBase, SecProts };
    }
    // BackingFile is snapshotted once and intentionally cleared so lazy growth never touches a dangling Win32 HANDLE.
    SectionHandleMap[Handle] = SectionHandleMeta{
        EffMax, nullptr, std::move(Backing), std::move(NameKey), std::move(DispName),
        ReadOnly, false, IsImage, std::move(ImgPath), PrefBase, std::move(SecProts)
    };
    OutHandle = (HANDLE)Handle;
    return STATUS_SUCCESS;
}

HANDLE SectionHandleManager::AllocateHandle(uint64_t MaxSize, HANDLE BackingFile, const wchar_t* OptionalName, bool ReadOnly) {
    HANDLE Out = nullptr;
    CreateSection(MaxSize, BackingFile, OptionalName, ReadOnly, 0x08000000u /*SEC_COMMIT*/, nullptr, Out);
    return Out;
}

HANDLE SectionHandleManager::DuplicateHandle(HANDLE SourceHandle) {
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    auto It = SectionHandleMap.find((uint64_t)SourceHandle);
    if (It == SectionHandleMap.end()) return nullptr;
    uint64_t NewH = SectionHandleCounter++;
    SectionHandleMeta Copy = It->second;
    Copy.BackingFile = nullptr;
    SectionHandleMap[NewH] = std::move(Copy);
    return (HANDLE)NewH;
}

NTSTATUS SectionHandleManager::OpenNamedSection(const wchar_t* Name, ACCESS_MASK DesiredAccess, HANDLE& OutHandle) {
    OutHandle = nullptr;
    if (!Name || !Name[0])
        return (NTSTATUS)0xC0000033L; // STATUS_OBJECT_NAME_INVALID

    constexpr ACCESS_MASK kSectionWriteMask =
        0x0002u /*SECTION_MAP_WRITE*/ |
        0x0010u /*SECTION_EXTEND_SIZE*/ |
        DELETE | WRITE_DAC | WRITE_OWNER | GENERIC_WRITE | GENERIC_ALL;

    std::wstring NameKey = NormalizeSectionNameKey(Name);
    {
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        auto It = NamedSectionMap.find(NameKey);
        if (It != NamedSectionMap.end()) {
            if (It->second.ReadOnly && (DesiredAccess & kSectionWriteMask) != 0) {
                return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
            }
            bool HandleRo = It->second.ReadOnly || ((DesiredAccess & (0x0002u | GENERIC_WRITE | GENERIC_ALL)) == 0 && DesiredAccess != 0);
            uint64_t Handle = SectionHandleCounter++;
            SectionHandleMap[Handle] = SectionHandleMeta{
                It->second.MaxSize, nullptr, It->second.Backing, NameKey, It->second.DisplayName,
                HandleRo, false, It->second.IsImageSection, It->second.ImagePath,
                It->second.PreferredBase, It->second.SectionProtections
            };
            OutHandle = (HANDLE)Handle;
            return STATUS_SUCCESS;
        }
    }

    if (_wcsicmp(Name, L"\\Device\\PhysicalMemory") == 0) {
        if ((DesiredAccess & kSectionWriteMask) != 0) {
            Logger::Log("{YEL}\tOpenNamedSection blocked write/extend access 0x%08x on non-guest section %ls{RESET}\n",
                (uint32_t)DesiredAccess, Name);
            return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
        }
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        uint64_t Handle = SectionHandleCounter++;
        SectionHandleMap[Handle] = SectionHandleMeta{ 0, nullptr, nullptr, L"\\device\\physicalmemory", L"\\Device\\PhysicalMemory", true, true };
        OutHandle = (HANDLE)Handle;
        return STATUS_SUCCESS;
    }

    const wchar_t* DllBaseName = nullptr;
    if (_wcsnicmp(Name, L"\\KnownDlls\\", 11) == 0) {
        DllBaseName = Name + 11;
    } else if (_wcsnicmp(Name, L"\\KnownDlls32\\", 13) == 0) {
        DllBaseName = Name + 13;
    }
    if (DllBaseName && DllBaseName[0] != L'\0') {
        std::wstring HostDllPath = GetHostSystem32FilePathW(DllBaseName);
        if (GetFileAttributesW(HostDllPath.c_str()) != INVALID_FILE_ATTRIBUTES &&
            (DesiredAccess & kSectionWriteMask) != 0) {
            Logger::Log("{YEL}\tOpenNamedSection blocked write/extend access 0x%08x on non-guest section %ls{RESET}\n",
                (uint32_t)DesiredAccess, Name);
            return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
        }
        HANDLE HFile = CreateFileW(
            HostDllPath.c_str(),
            GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            nullptr);
        if (HFile != INVALID_HANDLE_VALUE) {
            LARGE_INTEGER FileSz = {};
            uint64_t MaxSz = (GetFileSizeEx(HFile, &FileSz) && FileSz.QuadPart > 0)
                ? (uint64_t)FileSz.QuadPart
                : 0x10000ULL;
            HANDLE SecH = AllocateHandle(MaxSz, HFile, Name, true);
            // Clear BackingFile on metadata before closing host file handle
            {
                std::lock_guard<std::mutex> Lock(SectionHandleMutex);
                auto It = SectionHandleMap.find((uint64_t)SecH);
                if (It != SectionHandleMap.end()) {
                    It->second.BackingFile = nullptr;
                }
            }
            CloseHandle(HFile);
            OutHandle = SecH;
            Logger::Log("{GRN}\tOpenNamedSection: snapshotted read-only %ls -> section handle %p{RESET}\n",
                Name, OutHandle);
            return STATUS_SUCCESS;
        }
    }

    return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
}

bool SectionHandleManager::IsSectionHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    return SectionHandleMap.count((uint64_t)Handle) != 0;
}

bool SectionHandleManager::GetSectionInfo(HANDLE Handle, uint64_t& OutMaxSize, HANDLE& OutBackingFile) {
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    auto It = SectionHandleMap.find((uint64_t)Handle);
    if (It == SectionHandleMap.end())
        return false;
    OutMaxSize = It->second.MaxSize;
    OutBackingFile = It->second.BackingFile;
    return true;
}

void SectionHandleManager::RegisterSectionObject(uint64_t GuestObjUc, HANDLE SectionHandle) {
    if (!GuestObjUc || !SectionHandle)
        return;
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    if (SectionHandleMap.count((uint64_t)SectionHandle)) {
        GuestObjToSectionHandle[GuestObjUc] = (uint64_t)SectionHandle;
    }
}

HANDLE SectionHandleManager::ResolveSectionObjectToHandle(uint64_t GuestObjOrHandle) {
    if (!GuestObjOrHandle)
        return nullptr;
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    if (SectionHandleMap.count(GuestObjOrHandle))
        return (HANDLE)GuestObjOrHandle;
    auto ObjIt = GuestObjToSectionHandle.find(GuestObjOrHandle);
    if (ObjIt != GuestObjToSectionHandle.end() && SectionHandleMap.count(ObjIt->second))
        return (HANDLE)ObjIt->second;
    uintptr_t MappedH = HandleManager::GetHandle((uintptr_t)GuestObjOrHandle);
    if (MappedH && SectionHandleMap.count((uint64_t)MappedH))
        return (HANDLE)MappedH;
    return nullptr;
}

NTSTATUS SectionHandleManager::MapSectionView(
    HANDLE HandleOrObj,
    uint64_t SectionOffsetBytes,
    uint64_t RequestedSize,
    ULONG Win32Protect,
    bool AutoCreateForSyntheticObject,
    uint64_t& OutViewVa,
    uint64_t& OutViewSize,
    uint64_t OwnerProcUc)
{
    OutViewVa = 0;
    OutViewSize = 0;
    if (!HandleOrObj)
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE

    const uint64_t CurUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    const uint64_t EffOwnerUc = OwnerProcUc ? OwnerProcUc : CurUc;

    std::shared_ptr<SectionSharedBacking> Backing;
    uint64_t SecMaxSize = 0;
    bool IsPhysicalMemory = false;
    bool IsImageSection = false;
    std::wstring ImagePath;
    std::vector<ImageSectionProtSpan> SecProts;
    uint64_t Key = (uint64_t)HandleOrObj;

    {
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        uint64_t ResolvedKey = 0;
        if (SectionHandleMap.count(Key)) {
            ResolvedKey = Key;
        } else if (auto ObjIt = GuestObjToSectionHandle.find(Key); ObjIt != GuestObjToSectionHandle.end() && SectionHandleMap.count(ObjIt->second)) {
            ResolvedKey = ObjIt->second;
        } else {
            uintptr_t MappedH = HandleManager::GetHandle((uintptr_t)Key);
            if (MappedH && SectionHandleMap.count((uint64_t)MappedH)) {
                ResolvedKey = (uint64_t)MappedH;
                GuestObjToSectionHandle[Key] = ResolvedKey;
            }
        }

        if (!ResolvedKey) {
            if (!AutoCreateForSyntheticObject)
                return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
            uint64_t SynthMax = PAGE_ALIGN_UP(SectionOffsetBytes + (RequestedSize ? RequestedSize : 0x4000ULL));
            auto SynthBacking = CreateSectionBacking(SynthMax, nullptr);
            if (!SynthBacking)
                return STATUS_NO_MEMORY;
            uint64_t NewH = SectionHandleCounter++;
            SectionHandleMap[NewH] = SectionHandleMeta{ SynthMax, nullptr, SynthBacking };
            GuestObjToSectionHandle[Key] = NewH;
            ResolvedKey = NewH;
        }

        auto& Meta = SectionHandleMap[ResolvedKey];
        if (Meta.ReadOnly) {
            ULONG BaseProt = Win32Protect & 0xFFu;
            if (BaseProt == PAGE_READWRITE || BaseProt == PAGE_EXECUTE_READWRITE) {
                return (NTSTATUS)0xC000004EL; // STATUS_SECTION_PROTECTION
            }
            if (Win32Protect == 0) {
                Win32Protect = Meta.IsImageSection ? PAGE_EXECUTE_READ : PAGE_READONLY;
            }
        } else if (Win32Protect == 0) {
            Win32Protect = PAGE_READWRITE;
        }
        SecMaxSize = Meta.MaxSize;
        Backing = Meta.Backing;
        IsPhysicalMemory = Meta.IsPhysicalMemory;
        IsImageSection = Meta.IsImageSection;
        ImagePath = Meta.ImagePath;
        SecProts = Meta.SectionProtections;
    }

    uint64_t AlignedOffset = SectionOffsetBytes & ~0xFFFULL;
    uint64_t SubPageDelta = SectionOffsetBytes - AlignedOffset;
    if (IsPhysicalMemory) {
        if (AlignedOffset >= (1ULL << 48))
            return STATUS_INVALID_PARAMETER;
        uint64_t MapSize = (RequestedSize > 0) ? (RequestedSize + SubPageDelta) : 0x1000ULL;
        if (MapSize == 0) MapSize = 0x1000ULL;
        if (MapSize > 0x10000000ULL)
            return STATUS_NO_MEMORY;
        uint64_t AlignedMapSize = PAGE_ALIGN_UP(MapSize);
        std::vector<void*> HostPages;
        if (!ProcessVmManager::ResolveOrCreatePhysPages(AlignedOffset, AlignedMapSize, HostPages) || HostPages.empty())
            return STATUS_NO_MEMORY;
        uint32_t Perms = (Win32Protect != 0) ? NtProtectToUcPerms(Win32Protect) : UC_PROT_READ;
        uint64_t AliasVa = ProcessVmManager::MapPagesAlias(HostPages, /*UserMode=*/true, Perms);
        if (!AliasVa)
            return STATUS_NO_MEMORY;
        {
            std::lock_guard<std::mutex> Lock(SectionHandleMutex);
            MappedSectionViews[AliasVa] = MappedSectionViewEntry{ AliasVa, AlignedMapSize, EffOwnerUc, nullptr, L"", true, false };
        }
        OutViewVa = AliasVa + SubPageDelta;
        OutViewSize = AlignedMapSize;
        return STATUS_SUCCESS;
    }
    if (AlignedOffset >= SecMaxSize && SecMaxSize > 0)
        return (NTSTATUS)0xC0000040L; // STATUS_SECTION_TOO_BIG / invalid view offset

    uint64_t AvailFromOffset = (SecMaxSize > AlignedOffset) ? (SecMaxSize - AlignedOffset) : 0x1000ULL;
    uint64_t MapSize = (RequestedSize > 0) ? (RequestedSize + SubPageDelta) : AvailFromOffset;
    if (MapSize == 0)
        MapSize = 0x1000ULL;
    if (MapSize > 0x10000000ULL)
        MapSize = 0x10000000ULL;

    uint64_t AlignedMapSize = PAGE_ALIGN_UP(MapSize);
    if (!Backing || (AlignedOffset + AlignedMapSize > Backing->Capacity)) {
        uint64_t NeededCap = AlignedOffset + AlignedMapSize;
        if (NeededCap > 0x10000000ULL)
            return STATUS_NO_MEMORY;
        auto Grown = CreateSectionBacking(NeededCap, nullptr);
        if (!Grown)
            return STATUS_NO_MEMORY;
        if (Backing && Backing->HostBuf && Backing->Capacity > 0) {
            memcpy(Grown->HostBuf, Backing->HostBuf, (size_t)((Backing->Capacity < Grown->Capacity) ? Backing->Capacity : Grown->Capacity));
        }
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        HANDLE ResolvedH = nullptr;
        if (SectionHandleMap.count(Key)) ResolvedH = (HANDLE)Key;
        else if (auto ObjIt = GuestObjToSectionHandle.find(Key); ObjIt != GuestObjToSectionHandle.end()) ResolvedH = (HANDLE)ObjIt->second;
        if (ResolvedH && SectionHandleMap.count((uint64_t)ResolvedH)) {
            SectionHandleMap[(uint64_t)ResolvedH].Backing = Grown;
            if (SectionHandleMap[(uint64_t)ResolvedH].MaxSize < NeededCap)
                SectionHandleMap[(uint64_t)ResolvedH].MaxSize = NeededCap;
        }
        Backing = Grown;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc)
        Uc = UnicornEmu::PrimaryEngine;

    void* ViewHostPtr = (uint8_t*)Backing->HostBuf + AlignedOffset;
    uint64_t UcAddr = 0;
    if (EffOwnerUc == CurUc) {
        UcAddr = UnicornMem::AllocateUsermode(Uc, AlignedMapSize, ViewHostPtr);
        if (!UcAddr)
            return STATUS_NO_MEMORY;
        if (Win32Protect != 0) {
            uint32_t Perms = NtProtectToUcPerms(Win32Protect);
            UnicornMem::SetPageProtection(Uc, UcAddr, AlignedMapSize, Perms);
        }
        if (IsImageSection) {
            for (const auto& Sp : SecProts) {
                if (Sp.RvaEnd <= AlignedOffset || Sp.RvaStart >= AlignedOffset + AlignedMapSize) continue;
                uint64_t OffStart = (Sp.RvaStart > AlignedOffset) ? (Sp.RvaStart - AlignedOffset) : 0;
                uint64_t OffEnd = (Sp.RvaEnd < AlignedOffset + AlignedMapSize) ? (Sp.RvaEnd - AlignedOffset) : AlignedMapSize;
                if (OffEnd > OffStart) {
                    UnicornMem::SetPageProtection(Uc, UcAddr + OffStart, OffEnd - OffStart, NtProtectToUcPerms(Sp.Protect));
                }
            }
        }
    } else {
        UcAddr = ProcessVmManager::ReserveCrossProcessVa(EffOwnerUc, AlignedMapSize);
        if (!UcAddr)
            return STATUS_NO_MEMORY;
    }

    ProcessVmManager::RegisterExternalView(
        EffOwnerUc, UcAddr, AlignedMapSize, ViewHostPtr, Win32Protect,
        IsImageSection ? MEM_IMAGE : MEM_MAPPED, ImagePath, (EffOwnerUc == CurUc) ? Uc : nullptr);

    {
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        MappedSectionViews[UcAddr] = MappedSectionViewEntry{ UcAddr, AlignedMapSize, EffOwnerUc, Backing, ImagePath, false, IsImageSection };
    }

    OutViewVa = UcAddr + SubPageDelta;
    OutViewSize = AlignedMapSize;
    return STATUS_SUCCESS;
}

bool SectionHandleManager::UnmapSectionView(uint64_t BaseAddress, uint64_t OwnerProcUc) {
    if (!BaseAddress)
        return false;
    uint64_t PageBase = BaseAddress & ~0xFFFULL;
    uint64_t MatchBase = 0;
    uint64_t MatchOwnerUc = 0;
    bool IsPhysAlias = false;
    {
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        auto It = MappedSectionViews.find(PageBase);
        if (It == MappedSectionViews.end()) {
            for (const auto& Kv : MappedSectionViews) {
                if (BaseAddress >= Kv.second.BasePageVa && BaseAddress < Kv.second.BasePageVa + Kv.second.MappedSize) {
                    MatchBase = Kv.first;
                    MatchOwnerUc = Kv.second.OwnerProcUc;
                    IsPhysAlias = Kv.second.IsPhysAlias;
                    break;
                }
            }
        } else {
            MatchBase = PageBase;
            MatchOwnerUc = It->second.OwnerProcUc;
            IsPhysAlias = It->second.IsPhysAlias;
        }
        if (!MatchBase)
            return false;
        MappedSectionViews.erase(MatchBase);
    }

    if (IsPhysAlias) {
        ProcessVmManager::UnmapAlias(MatchBase);
        return true;
    }
    uint64_t EffOwner = OwnerProcUc ? OwnerProcUc : MatchOwnerUc;
    ProcessVmManager::UnregisterExternalView(EffOwner, MatchBase);
    uint64_t CurUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    if (MatchOwnerUc == 0 || MatchOwnerUc == CurUc) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreeUsermode(Uc, MatchBase);
    }
    return true;
}

bool SectionHandleManager::LookupMappedViewImagePath(uint64_t BaseAddress, std::wstring& OutPath, uint64_t* OutViewBase, uint64_t* OutViewSize) {
    OutPath.clear();
    if (!BaseAddress) return false;
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    for (const auto& [Base, Entry] : MappedSectionViews) {
        if (BaseAddress >= Base && BaseAddress < Base + Entry.MappedSize && !Entry.ImagePath.empty()) {
            OutPath = Entry.ImagePath;
            if (OutViewBase) *OutViewBase = Base;
            if (OutViewSize) *OutViewSize = Entry.MappedSize;
            return true;
        }
    }
    return false;
}

void SectionHandleManager::FreeHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    uint64_t Key = (uint64_t)Handle;
    SectionHandleMap.erase(Key);
    for (auto It = GuestObjToSectionHandle.begin(); It != GuestObjToSectionHandle.end(); ) {
        if (It->second == Key)
            It = GuestObjToSectionHandle.erase(It);
        else
            ++It;
    }
}

bool SectionHandleManager::LookupSectionName(HANDLE HandleOrObj, std::wstring& OutName) {
    OutName.clear();
    if (!HandleOrObj) return false;
    uint64_t Key = (uint64_t)HandleOrObj;
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    uint64_t Resolved = 0;
    if (SectionHandleMap.count(Key)) Resolved = Key;
    else if (auto It = GuestObjToSectionHandle.find(Key); It != GuestObjToSectionHandle.end()) Resolved = It->second;
    else if (uintptr_t Mapped = HandleManager::GetHandle((uintptr_t)Key); Mapped && SectionHandleMap.count((uint64_t)Mapped)) Resolved = (uint64_t)Mapped;
    if (!Resolved) return false;
    const auto& Meta = SectionHandleMap[Resolved];
    OutName = !Meta.DisplayName.empty() ? Meta.DisplayName : Meta.NameKey;
    return !OutName.empty();
}

void SectionHandleManager::CollectNamedSections(std::vector<std::wstring>& OutNames) {
    OutNames.clear();
    std::lock_guard<std::mutex> Lock(SectionHandleMutex);
    for (const auto& [Key, Rec] : NamedSectionMap) {
        OutNames.push_back(!Rec.DisplayName.empty() ? Rec.DisplayName : Key);
    }
}

NTSTATUS h_ZwCreateSection(
    PHANDLE SectionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes,
    PLARGE_INTEGER MaximumSize, ULONG SectionPageProtection, ULONG AllocationAttributes, HANDLE FileHandle)
{
    (void)DesiredAccess;
    auto HostOutHandle = UcPtr(SectionHandle);
    if (!HostOutHandle)
        return STATUS_INVALID_PARAMETER;

    std::wstring ResolvedSecPath;
    NTSTATUS PathSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, ResolvedSecPath, nullptr);
    if (PathSt < 0) return PathSt;
    const wchar_t* SecName = ResolvedSecPath.empty() ? nullptr : ResolvedSecPath.c_str();
    if (SecName && SecName[0]) {
        std::wstring NameKey = NormalizeSectionNameKey(SecName);
        std::lock_guard<std::mutex> Lock(SectionHandleMutex);
        if (NamedSectionMap.count(NameKey)) {
            return (NTSTATUS)0xC0000035L; // STATUS_OBJECT_NAME_COLLISION
        }
    }

    uint64_t MaxSz = 0;
    if (MaximumSize) {
        if (auto* HostMax = UcPtr(MaximumSize)) {
            if (HostMax->QuadPart > 0)
                MaxSz = (uint64_t)HostMax->QuadPart;
        }
    }
    if (MaxSz == 0 && FileHandle && FileHandle != INVALID_HANDLE_VALUE &&
        ((uint64_t)(uintptr_t)FileHandle < 0xFFFF000000000000ULL)) {
        LARGE_INTEGER FileSz = {};
        if (GetFileSizeEx(FileHandle, &FileSz) && FileSz.QuadPart > 0) {
            MaxSz = (uint64_t)FileSz.QuadPart;
        }
    }
    if (MaxSz == 0)
        MaxSz = 0x10000;

    bool SecReadOnly = false;
    if (SectionPageProtection != 0) {
        ULONG BaseSecProt = SectionPageProtection & 0xFFu;
        if (BaseSecProt == PAGE_READONLY || BaseSecProt == PAGE_EXECUTE || BaseSecProt == PAGE_EXECUTE_READ || BaseSecProt == PAGE_NOACCESS)
            SecReadOnly = true;
    }
    HANDLE NewH = nullptr;
    NTSTATUS CreateSt = SectionHandleManager::CreateSection(MaxSz, FileHandle, SecName, SecReadOnly, AllocationAttributes, nullptr, NewH);
    if (CreateSt < 0) return CreateSt;
    *HostOutHandle = NewH;
    Logger::Log("{BLU}\tZwCreateSection: name=%ls file=%p maxSize=0x%llx attrs=0x%x -> section handle %p{RESET}\n",
        SecName ? SecName : L"(anon)", FileHandle, MaxSz, AllocationAttributes, NewH);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwMapViewOfSection(
    HANDLE SectionHandle, HANDLE ProcessHandle, PVOID* BaseAddress,
    uint64_t ZeroBits, uint64_t CommitSize, PLARGE_INTEGER SectionOffset,
    uint64_t* ViewSize, uint32_t InheritDisposition, ULONG AllocationType, ULONG Win32Protect)
{
    (void)ZeroBits; (void)CommitSize; (void)InheritDisposition; (void)AllocationType;
    auto HostBaseAddress = BaseAddress ? UcPtr(BaseAddress) : nullptr;
    auto HostViewSize = ViewSize ? UcPtr(ViewSize) : nullptr;
    if (!HostBaseAddress || !HostViewSize)
        return STATUS_INVALID_PARAMETER;

    LARGE_INTEGER Offset = {};
    if (SectionOffset) {
        if (auto* HostOffset = UcPtr(SectionOffset)) {
            if (HostOffset->QuadPart < 0)
                return STATUS_INVALID_PARAMETER;
            Offset = *HostOffset;
        }
    }

    uint64_t OwnerProcUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    uint64_t ReqSize = *HostViewSize;
    uint64_t MappedVa = 0;
    uint64_t MappedSz = 0;
    NTSTATUS St = SectionHandleManager::MapSectionView(
        SectionHandle,
        (uint64_t)Offset.QuadPart,
        ReqSize,
        Win32Protect,
        /*AutoCreateForSyntheticObject=*/false,
        MappedVa,
        MappedSz,
        OwnerProcUc);
    if (St >= 0) {
        *HostBaseAddress = (PVOID)MappedVa;
        *HostViewSize = MappedSz;
        if (SectionOffset) {
            if (auto* HostOffset = UcPtr(SectionOffset)) {
                HostOffset->QuadPart = (LONGLONG)(Offset.QuadPart & ~0xFFFLL);
            }
        }
        Logger::Log("{BLU}\tZwMapViewOfSection: section=%p proc=0x%llx offset=0x%llx size=0x%llx -> user VA 0x%llx{RESET}\n",
            SectionHandle, OwnerProcUc, Offset.QuadPart, MappedSz, MappedVa);
        return STATUS_SUCCESS;
    }

    Logger::Log("{YEL}\tZwMapViewOfSection: rejecting unknown/host section=%p -> 0x%08x (host ntdll isolated){RESET}\n",
        SectionHandle, (uint32_t)St);
    return St;
}

NTSTATUS h_ZwUnmapViewOfSection(HANDLE ProcessHandle, PVOID BaseAddress)
{
    uint64_t OwnerProcUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    uint64_t TargetVa = (uint64_t)BaseAddress;
    if (SectionHandleManager::UnmapSectionView(TargetVa, OwnerProcUc)) {
        Logger::Log("{BLU}\tZwUnmapViewOfSection: unmapped section view 0x%llx{RESET}\n", TargetVa);
        return STATUS_SUCCESS;
    }
    if (TargetVa && TargetVa < 0x7FFFFFFEFFFFULL && UnicornMem::IsTracked(TargetVa)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreeUsermode(Uc, TargetVa);
        Logger::Log("{BLU}\tZwUnmapViewOfSection: unmapped tracked user view 0x%llx{RESET}\n", TargetVa);
        return STATUS_SUCCESS;
    }

    Logger::Log("{YEL}\tZwUnmapViewOfSection: base=%p not a mapped guest view -> STATUS_NOT_MAPPED_VIEW{RESET}\n", BaseAddress);
    return (NTSTATUS)0xC0000019L; // STATUS_NOT_MAPPED_VIEW (never touch host KEVLAR.exe mappings)
}

ULONG UcPermsToNtProtect(uint32_t Perms) {
    if (Perms == UC_PROT_NONE) return PAGE_NOACCESS;
    if (Perms == UC_PROT_READ) return PAGE_READONLY;
    if (Perms == (UC_PROT_READ | UC_PROT_WRITE)) return PAGE_READWRITE;
    if (Perms == UC_PROT_EXEC) return PAGE_EXECUTE;
    if (Perms == (UC_PROT_READ | UC_PROT_EXEC)) return PAGE_EXECUTE_READ;
    return PAGE_EXECUTE_READWRITE;
}

uint32_t NtProtectToUcPerms(ULONG Protect) {
    ULONG BaseProt = Protect & 0xFF;
    switch (BaseProt) {
    case PAGE_NOACCESS:          return UC_PROT_NONE;
    case PAGE_READONLY:          return UC_PROT_READ;
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:         return UC_PROT_READ | UC_PROT_WRITE;
    case PAGE_EXECUTE:
    case PAGE_EXECUTE_READ:      return UC_PROT_EXEC | UC_PROT_READ;
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY: return UC_PROT_ALL;
    default:                     return UC_PROT_ALL;
    }
}

NTSTATUS h_ZwLockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType) {
    (void)BaseAddress; (void)RegionSize; (void)MapType;
    Logger::Log("{BLU}\tZwLockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return 0;
}

NTSTATUS h_ZwUnlockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType) {
    (void)BaseAddress; (void)RegionSize; (void)MapType;
    Logger::Log("{BLU}\tZwUnlockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return 0;
}

NTSTATUS h_ZwFlushInstructionCache(HANDLE ProcessHandle, void* BaseAddress, uint64_t Length) {
    (void)Length;
    Logger::Log("{BLU}\tZwFlushInstructionCache: handle=%p base=%p{RESET}\n", ProcessHandle, BaseAddress);
    return 0;
}

NTSTATUS h_NtAllocateVirtualMemoryEx(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize,
    ULONG AllocationType, ULONG PageProtection, PVOID ExtendedParameters, ULONG ExtendedParameterCount)
{
    Logger::Log("{BLU}\tNtAllocateVirtualMemoryEx: handle=%p base=%p size=%p type=%08x protect=%08x ext=%p count=%u{RESET}\n",
        ProcessHandle, BaseAddress, RegionSize, AllocationType, PageProtection, ExtendedParameters, ExtendedParameterCount);
    return h_ZwAllocateVirtualMemory(ProcessHandle, BaseAddress, 0, RegionSize, AllocationType, PageProtection);
}

NTSTATUS h_ZwReadVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, void* Buffer,
    uint64_t BufferSize, uint64_t* NumberOfBytesRead)
{
    auto HostRead = UcPtr(NumberOfBytesRead);
    if (HostRead) *HostRead = 0;
    Logger::Log("{BLU}\tZwReadVirtualMemory: handle=%p base=%p size=%llu{RESET}\n",
        ProcessHandle, BaseAddress, BufferSize);
    if (!Buffer || !BaseAddress)
        return STATUS_ACCESS_VIOLATION;
    if (BufferSize == 0)
        return STATUS_SUCCESS;

    const uint64_t CallerOwner = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    std::vector<uint8_t> Tmp((size_t)BufferSize, 0);

    bool ReadOk = false;
    if (void* ProcSrc = ProcessVmManager::ResolveProcessVaRange(OwnerUc, (uint64_t)BaseAddress, BufferSize)) {
        memcpy(Tmp.data(), ProcSrc, (size_t)BufferSize);
        ReadOk = true;
    } else if (((uint64_t)BaseAddress >= 0xFFFF800000000000ULL) || (OwnerUc == CallerOwner)) {
        ReadOk = UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress, Tmp.data(), (size_t)BufferSize);
    }
    if (!ReadOk)
        return (NTSTATUS)0x8000000D; // STATUS_PARTIAL_COPY (never read host KEVLAR.exe memory)

    if (void* ProcDst = ProcessVmManager::ResolveProcessVaRange(CallerOwner, (uint64_t)Buffer, BufferSize)) {
        memcpy(ProcDst, Tmp.data(), (size_t)BufferSize);
    } else if (!UnicornMem::WriteGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)Buffer, Tmp.data(), (size_t)BufferSize)) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (HostRead) *HostRead = BufferSize;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwWriteVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, void* Buffer,
    uint64_t BufferSize, uint64_t* NumberOfBytesWritten)
{
    auto HostWritten = UcPtr(NumberOfBytesWritten);
    if (HostWritten) *HostWritten = 0;
    Logger::Log("{BLU}\tZwWriteVirtualMemory: handle=%p base=%p size=%llu{RESET}\n",
        ProcessHandle, BaseAddress, BufferSize);
    if (!Buffer || !BaseAddress)
        return STATUS_ACCESS_VIOLATION;
    if (BufferSize == 0)
        return STATUS_SUCCESS;

    const uint64_t CallerOwner = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    std::vector<uint8_t> Tmp((size_t)BufferSize, 0);

    if (void* ProcSrc = ProcessVmManager::ResolveProcessVaRange(CallerOwner, (uint64_t)Buffer, BufferSize)) {
        memcpy(Tmp.data(), ProcSrc, (size_t)BufferSize);
    } else if (!UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)Buffer, Tmp.data(), (size_t)BufferSize)) {
        return STATUS_ACCESS_VIOLATION;
    }

    if (void* ProcDst = ProcessVmManager::ResolveProcessVaRange(OwnerUc, (uint64_t)BaseAddress, BufferSize)) {
        memcpy(ProcDst, Tmp.data(), (size_t)BufferSize);
        if (HostWritten) *HostWritten = BufferSize;
        return STATUS_SUCCESS;
    }
    const bool AllowCallerSpaceFallback = ((uint64_t)BaseAddress >= 0xFFFF800000000000ULL) || (OwnerUc == CallerOwner);
    if (AllowCallerSpaceFallback &&
        UnicornMem::WriteGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress, Tmp.data(), (size_t)BufferSize)) {
        if (HostWritten) *HostWritten = BufferSize;
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0x8000000D; // STATUS_PARTIAL_COPY (never overwrite host KEVLAR.exe memory)
}

void* ProcessVmManager::ResolveVaToHostPtr(uint64_t Va) {
    if (!Va) return nullptr;
    bool Blocked = false;
    if (void* Ov = GuestPageTables::ResolveEnginePteOverrideHostPtr(nullptr, Va, Blocked))
        return Ov;
    if (Blocked)
        return nullptr;
    if (GuestPageTables::IsSelfRefVa(Va)) return GuestPageTables::ResolveSelfRefVa(nullptr, Va);
    if (void* P = ResolveProcessOrAliasVaToHostPtr(Va)) return P;
    if (void* P = UnicornMem::UcToHost(Va)) return P;
    {
        std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        for (const auto& R : UnicornEmu::MappedRegions) {
            if (R.HostPtr && Va >= R.UcBase && Va < R.UcBase + R.Size)
                return (uint8_t*)R.HostPtr + (Va - R.UcBase);
        }
    }
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (Mod.Pe && Va >= Mod.UcBase && Va < Mod.UcBase + Mod.Size) {
            if (uint64_t HostBase = Mod.Pe->GetMappedImageBase())
                return (uint8_t*)HostBase + (Va - Mod.UcBase);
        }
    }
    return nullptr;
}

bool ProcessVmManager::IsPhysicalAddressInRam(uint64_t PhysAddr) {
    for (const auto& R : myRam) {
        if (R.size == 0) break;
        if (PhysAddr >= R.base && PhysAddr < R.base + R.size) return true;
    }
    return false;
}

void* ProcessVmManager::ResolveOrCreatePhysRangeHostPtr(uint64_t PhysPageBase, uint64_t SpanBytes) {
    std::vector<void*> Pages;
    if (!ResolveOrCreatePhysPages(PhysPageBase, SpanBytes, Pages) || Pages.empty()) return nullptr;
    return Pages[0];
}

uint64_t ProcessVmManager::GetCurrentProcessSpaceUc() {
    if (auto* CurEth = UnicornThread::GetCurrentEthread()) {
        if (CurEth->Tcb.ApcState.Process) return (uint64_t)CurEth->Tcb.ApcState.Process;
    }
    if (FakeKernelThread.Tcb.ApcState.Process) return (uint64_t)FakeKernelThread.Tcb.ApcState.Process;
    return EPROCESS_BASE_UC;
}

uint64_t ProcessVmManager::ResolveProcessHandleToUc(HANDLE ProcessHandle) {
    uint64_t Raw = (uint64_t)(uintptr_t)ProcessHandle;
    if (Raw == ~0ULL || Raw == 0xFFFFFFFFULL) return GetCurrentProcessSpaceUc();
    uint64_t Synth = LookupSyntheticProcessByHandle(ProcessHandle);
    return Synth ? Synth : GetCurrentProcessSpaceUc();
}
