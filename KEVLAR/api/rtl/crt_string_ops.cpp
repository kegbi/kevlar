#include "crt_string.h"
#include "core/debug/gdb_stub.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include <cstdio>
#include <cstdlib>
#include <cwctype>

static uc_engine* GetActiveEngineForCrt() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

void RaiseGuestExceptionFromHook(uint32_t ExceptionCode, uint64_t FaultAddr, uint64_t AccessType);

errno_t h_wcscpy_s(wchar_t* dest, rsize_t dest_size, const wchar_t* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = L'\0'; return EINVAL; }
    size_t I = 0;
    for (; I < dest_size; ++I) {
        HostDest[I] = HostSrc[I];
        if (HostSrc[I] == L'\0') return 0;
    }
    HostDest[0] = L'\0';
    return ERANGE;
}

errno_t h_wcscat_s(wchar_t* strDestination, size_t numberOfElements, const wchar_t* strSource) {
    auto HostDest = strDestination ? UcPtr(strDestination) : nullptr;
    auto HostSrc = strSource ? UcPtr((wchar_t*)strSource) : nullptr;
    if (!HostDest || numberOfElements == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = L'\0'; return EINVAL; }
    size_t DLen = 0;
    while (DLen < numberOfElements && HostDest[DLen] != L'\0') ++DLen;
    if (DLen >= numberOfElements) { HostDest[0] = L'\0'; return EINVAL; }
    size_t I = 0;
    for (; DLen + I < numberOfElements; ++I) {
        HostDest[DLen + I] = HostSrc[I];
        if (HostSrc[I] == L'\0') return 0;
    }
    HostDest[0] = L'\0';
    return ERANGE;
}

errno_t h_wcsncpy_s(wchar_t* dest, rsize_t dest_size, const wchar_t* src, rsize_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = L'\0'; return EINVAL; }
    if (count == 0) { HostDest[0] = L'\0'; return 0; }
    size_t Limit = (count == _TRUNCATE) ? (dest_size - 1) : count;
    size_t I = 0;
    for (; I < Limit && I < dest_size - 1; ++I) {
        if (HostSrc[I] == L'\0') { HostDest[I] = L'\0'; return 0; }
        HostDest[I] = HostSrc[I];
    }
    HostDest[I] = L'\0';
    if (count == _TRUNCATE) return (HostSrc[I] == L'\0') ? 0 : STRUNCATE;
    if (I == Limit && I < dest_size) return 0;
    if (count == dest_size && I == dest_size - 1 && HostSrc[I] == L'\0') return 0;
    HostDest[0] = L'\0';
    return ERANGE;
}

static size_t GuestRemainingBytes(const void* GuestPtr) {
    constexpr size_t kFallbackCap = 64u * 1024u;
    if (!GuestPtr) return 0;
    uint64_t Va = (uint64_t)(uintptr_t)GuestPtr;
    uint64_t Base = 0, Size = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Va, Base, Host, Size) && Host && Va >= Base && Va < Base + Size) {
        return (size_t)((Base + Size) - Va);
    }
    return kFallbackCap;
}

wchar_t* h_wcscpy(wchar_t* dest, const wchar_t* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t MaxDest = GuestRemainingBytes(dest) / sizeof(wchar_t);
        const size_t MaxSrc = GuestRemainingBytes(src) / sizeof(wchar_t);
        const size_t Lim = (std::min)(MaxDest, MaxSrc);
        if (Lim > 0) {
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != L'\0'; ++I) {
                HostDest[I] = HostSrc[I];
            }
            HostDest[I] = L'\0';
        }
    }
    return dest;
}

wchar_t* h_wcscat(wchar_t* dest, const wchar_t* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t MaxDest = GuestRemainingBytes(dest) / sizeof(wchar_t);
        const size_t MaxSrc = GuestRemainingBytes(src) / sizeof(wchar_t);
        size_t DLen = 0;
        while (DLen < MaxDest && HostDest[DLen] != L'\0') ++DLen;
        if (DLen < MaxDest) {
            const size_t Rem = MaxDest - DLen;
            const size_t Lim = (std::min)(Rem, MaxSrc);
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != L'\0'; ++I) {
                HostDest[DLen + I] = HostSrc[I];
            }
            HostDest[DLen + I] = L'\0';
        }
    }
    return dest;
}

wchar_t* h_wcsncpy(wchar_t* dest, const wchar_t* src, size_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((wchar_t*)src) : nullptr;
    if (HostDest && HostSrc && count > 0) {
        const size_t MaxDest = GuestRemainingBytes(dest) / sizeof(wchar_t);
        const size_t MaxSrc = GuestRemainingBytes(src) / sizeof(wchar_t);
        const size_t SafeCount = (std::min)(count, MaxDest);
        const size_t CopyLim = (std::min)(SafeCount, MaxSrc);
        size_t I = 0;
        for (; I < CopyLim && HostSrc[I] != L'\0'; ++I) {
            HostDest[I] = HostSrc[I];
        }
        for (; I < SafeCount; ++I) {
            HostDest[I] = L'\0';
        }
    }
    return dest;
}

errno_t h_strcpy_s(char* dest, rsize_t dest_size, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = '\0'; return EINVAL; }
    size_t I = 0;
    for (; I < dest_size; ++I) {
        HostDest[I] = HostSrc[I];
        if (HostSrc[I] == '\0') return 0;
    }
    HostDest[0] = '\0';
    return ERANGE;
}

errno_t h_strcat_s(char* dest, rsize_t dest_size, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = '\0'; return EINVAL; }
    size_t DLen = 0;
    while (DLen < dest_size && HostDest[DLen] != '\0') ++DLen;
    if (DLen >= dest_size) { HostDest[0] = '\0'; return EINVAL; }
    size_t I = 0;
    for (; DLen + I < dest_size; ++I) {
        HostDest[DLen + I] = HostSrc[I];
        if (HostSrc[I] == '\0') return 0;
    }
    HostDest[0] = '\0';
    return ERANGE;
}

errno_t h_strncpy_s(char* dest, rsize_t dest_size, const char* src, rsize_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (!HostDest || dest_size == 0) return EINVAL;
    if (!HostSrc) { HostDest[0] = '\0'; return EINVAL; }
    if (count == 0) { HostDest[0] = '\0'; return 0; }
    size_t Limit = (count == _TRUNCATE) ? (dest_size - 1) : count;
    size_t I = 0;
    for (; I < Limit && I < dest_size - 1; ++I) {
        if (HostSrc[I] == '\0') { HostDest[I] = '\0'; return 0; }
        HostDest[I] = HostSrc[I];
    }
    HostDest[I] = '\0';
    if (count == _TRUNCATE) return (HostSrc[I] == '\0') ? 0 : STRUNCATE;
    if (I == Limit && (I < dest_size)) return 0;
    if (count == dest_size && I == dest_size - 1 && HostSrc[I] == '\0') return 0;
    HostDest[0] = '\0';
    return ERANGE;
}

char* h_strcpy(char* dest, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t Lim = (std::min)(GuestRemainingBytes(dest), GuestRemainingBytes(src));
        if (Lim > 0) {
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != '\0'; ++I) {
                HostDest[I] = HostSrc[I];
            }
            HostDest[I] = '\0';
        }
    }
    return dest;
}

char* h_strcat(char* dest, const char* src) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (HostDest && HostSrc) {
        const size_t MaxDest = GuestRemainingBytes(dest);
        const size_t MaxSrc = GuestRemainingBytes(src);
        size_t DLen = 0;
        while (DLen < MaxDest && HostDest[DLen] != '\0') ++DLen;
        if (DLen < MaxDest) {
            const size_t Lim = (std::min)(MaxDest - DLen, MaxSrc);
            size_t I = 0;
            for (; I + 1 < Lim && HostSrc[I] != '\0'; ++I) {
                HostDest[DLen + I] = HostSrc[I];
            }
            HostDest[DLen + I] = '\0';
        }
    }
    return dest;
}

char* h_strncpy(char* dest, const char* src, size_t count) {
    auto HostDest = dest ? UcPtr(dest) : nullptr;
    auto HostSrc = src ? UcPtr((char*)src) : nullptr;
    if (HostDest && HostSrc && count > 0) {
        const size_t SafeCount = (std::min)(count, GuestRemainingBytes(dest));
        const size_t CopyLim = (std::min)(SafeCount, GuestRemainingBytes(src));
        size_t I = 0;
        for (; I < CopyLim && HostSrc[I] != '\0'; ++I) {
            HostDest[I] = HostSrc[I];
        }
        for (; I < SafeCount; ++I) {
            HostDest[I] = '\0';
        }
    }
    return dest;
}

static void ValidateUserProbe(void* address, size_t len, ULONG align, bool IsWrite) {
    if (len == 0)
        return;
    uint64_t Va = (uint64_t)address;
    const uint64_t AccessType = IsWrite ? 1ULL : 0ULL;
    if (align > 1 && (Va & ((uint64_t)align - 1ULL)) != 0) {
        RaiseGuestExceptionFromHook(STATUS_DATATYPE_MISALIGNMENT, Va, AccessType);
        return;
    }
    constexpr uint64_t kMmUserProbeLimit = 0x7FFFFFFF0000ULL;
    if (Va == 0 || (Va + (uint64_t)len < Va) || (Va + (uint64_t)len > kMmUserProbeLimit)) {
        RaiseGuestExceptionFromHook(STATUS_ACCESS_VIOLATION_EX, Va, AccessType);
        return;
    }
    uc_engine* Uc = GetActiveEngineForCrt();
    if (!Uc)
        return;
    const uint32_t ReqPerm = IsWrite ? UC_PROT_WRITE : UC_PROT_READ;
    uint64_t EndVa = Va + (uint64_t)len - 1ULL;
    uint64_t PageStart = Va & ~0xFFFULL;
    uint64_t PageEnd = EndVa & ~0xFFFULL;
    uc_mem_region* Regions = nullptr;
    uint32_t RegionCount = 0;
    bool HasRegions = (uc_mem_regions(Uc, &Regions, &RegionCount) == UC_ERR_OK && Regions != nullptr);
    for (uint64_t Page = PageStart; Page <= PageEnd; Page += 0x1000ULL) {
        bool Permitted = false;
        if (HasRegions) {
            for (uint32_t I = 0; I < RegionCount; ++I) {
                if (Page >= Regions[I].begin && Page <= Regions[I].end) {
                    Permitted = ((Regions[I].perms & ReqPerm) == ReqPerm);
                    break;
                }
            }
        }
        if (Permitted && (UnicornMem::GetPageProtection(Page, UC_PROT_ALL) & ReqPerm) != ReqPerm) {
            Permitted = false;
        }
        if (Permitted && GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, Page)) {
            Permitted = false;
        }
        if (!Permitted) {
            if (Regions) uc_free(Regions);
            uint64_t FaultVa = (Page == PageStart) ? Va : Page;
            RaiseGuestExceptionFromHook(STATUS_ACCESS_VIOLATION_EX, FaultVa, AccessType);
            return;
        }
    }
    if (Regions) uc_free(Regions);
}

void h_ProbeForRead(void* address, size_t len, ULONG align) {
    Logger::Log("{CYN}\tProbeForRead -> 0x%llx(len: %zu) align: %u{RESET}\n", (uint64_t)address, len, align);
    ValidateUserProbe(address, len, align, false);
}

void h_ProbeForWrite(void* address, size_t len, ULONG align) {
    Logger::Log("{CYN}\tProbeForWrite -> 0x%llx(len: %zu) align: %u{RESET}\n", (uint64_t)address, len, align);
    ValidateUserProbe(address, len, align, true);
}

int h__wcsnicmp(const wchar_t* Str1, const wchar_t* Str2, uint64_t Count) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _wcsnicmp(Host1, Host2, (size_t)Count);
}

int h__wcsicmp(const wchar_t* Str1, const wchar_t* Str2) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _wcsicmp(Host1, Host2);
}

int h__stricmp(const char* Str1, const char* Str2) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _stricmp(Host1, Host2);
}

int h__strnicmp(const char* Str1, const char* Str2, uint64_t Count) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return _strnicmp(Host1, Host2, (size_t)Count);
}

size_t h_wcslen(const wchar_t* Str) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    if (!Host) return 0;
    return wcslen(Host);
}

size_t h_strlen(const char* Str) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    if (!Host) return 0;
    return strlen(Host);
}

wchar_t* h_wcsrchr(const wchar_t* Str, wchar_t Ch) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = wcsrchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (wchar_t*)((uint64_t)Str + Offset);
}

wchar_t* h_wcschr(const wchar_t* Str, wchar_t Ch) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = wcschr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (wchar_t*)((uint64_t)Str + Offset);
}

char* h_strrchr(const char* Str, int Ch) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = strrchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (char*)((uint64_t)Str + Offset);
}

char* h_strchr(const char* Str, int Ch) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    if (!Host) return nullptr;
    auto Ret = strchr(Host, Ch);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host;
    return (char*)((uint64_t)Str + Offset);
}

int h_wcscmp(const wchar_t* Str1, const wchar_t* Str2) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return wcscmp(Host1, Host2);
}

int h_strcmp(const char* Str1, const char* Str2) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return strcmp(Host1, Host2);
}

int h_wcsncmp(const wchar_t* Str1, const wchar_t* Str2, size_t Count) {
    auto Host1 = Str1 ? UcPtr((wchar_t*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((wchar_t*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return wcsncmp(Host1, Host2, Count);
}

int h_strncmp(const char* Str1, const char* Str2, size_t Count) {
    auto Host1 = Str1 ? UcPtr((char*)Str1) : nullptr;
    auto Host2 = Str2 ? UcPtr((char*)Str2) : nullptr;
    if (!Host1 || !Host2) return (Host1 == Host2) ? 0 : (Host1 ? 1 : -1);
    return strncmp(Host1, Host2, Count);
}

wchar_t* h_wcsstr(const wchar_t* Str, const wchar_t* SubStr) {
    auto Host1 = Str ? UcPtr((wchar_t*)Str) : nullptr;
    auto Host2 = SubStr ? UcPtr((wchar_t*)SubStr) : nullptr;
    if (!Host1 || !Host2) return nullptr;
    auto Ret = wcsstr(Host1, Host2);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host1;
    return (wchar_t*)((uint64_t)Str + Offset);
}

char* h_strstr(const char* Str, const char* SubStr) {
    auto Host1 = Str ? UcPtr((char*)Str) : nullptr;
    auto Host2 = SubStr ? UcPtr((char*)SubStr) : nullptr;
    if (!Host1 || !Host2) return nullptr;
    auto Ret = strstr(Host1, Host2);
    if (!Ret) return nullptr;
    uint64_t Offset = (uint64_t)Ret - (uint64_t)Host1;
    return (char*)((uint64_t)Str + Offset);
}

int h_towupper(int C) { return towupper((wint_t)C); }
int h_towlower(int C) { return towlower((wint_t)C); }
int h_toupper(int C) { return toupper(C); }
int h_tolower(int C) { return tolower(C); }

int h_atoi(const char* Str) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    return Host ? atoi(Host) : 0;
}

int h__wtoi(const wchar_t* Str) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    return Host ? _wtoi(Host) : 0;
}

int64_t h__atoi64(const char* Str) {
    auto Host = Str ? UcPtr((char*)Str) : nullptr;
    return Host ? _atoi64(Host) : 0;
}

int64_t h__wtoi64(const wchar_t* Str) {
    auto Host = Str ? UcPtr((wchar_t*)Str) : nullptr;
    return Host ? _wtoi64(Host) : 0;
}
