#include "include/common.h"
#include "rtl_registry.h"
#include "api/ob/cm_callback.h"
#include "core/registry/virtual_fs.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/instruction_emulator.h"
#include "core/exception/seh_dispatch.h"
#include <cwctype>
#include <filesystem>
#include <map>
#include <vector>
#include <malloc.h>

namespace {

constexpr ULONG kRtlRegistryHandle   = 0x40000000u;
constexpr ULONG kRtlRegistryOptional = 0x80000000u;

constexpr ULONG kRtlQuerySubkey   = 0x00000001u;
constexpr ULONG kRtlQueryTopkey   = 0x00000002u;
constexpr ULONG kRtlQueryRequired = 0x00000004u;
constexpr ULONG kRtlQueryNoValue  = 0x00000008u;
constexpr ULONG kRtlQueryNoExpand = 0x00000010u;
constexpr ULONG kRtlQueryDirect   = 0x00000020u;
constexpr ULONG kRtlQueryDelete   = 0x00000040u;

struct KevlarRtlQueryRegistryTableEntry {
    uint64_t QueryRoutine;
    ULONG    Flags;
    uint32_t _Pad0;
    uint64_t Name;
    uint64_t EntryContext;
    ULONG    DefaultType;
    uint32_t _Pad1;
    uint64_t DefaultData;
    ULONG    DefaultLength;
    uint32_t _Pad2;
};

static uc_engine* GetActiveEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

static bool NtPathToWin32ReadOnly(const std::wstring& FullNtPath, HKEY& OutRoot, std::wstring& OutSubKey) {
    if (_wcsnicmp(FullNtPath.c_str(), L"\\Registry\\Machine\\", 18) == 0) {
        OutRoot = HKEY_LOCAL_MACHINE;
        OutSubKey = FullNtPath.substr(18);
        return true;
    }
    if (_wcsnicmp(FullNtPath.c_str(), L"\\Registry\\User\\", 15) == 0) {
        OutRoot = HKEY_USERS;
        OutSubKey = FullNtPath.substr(15);
        return true;
    }
    return false;
}

static std::wstring ResolveRelativeNtRegPath(ULONG RelativeTo, PCWSTR GuestOrRawPath) {
    if (RelativeTo & kRtlRegistryHandle) {
        HANDLE H = (HANDLE)GuestOrRawPath;
        std::wstring VregPath = VRegHandleManager::IsVRegHandle(H)
            ? VRegHandleManager::GetPath(H)
            : VRegHandleManager::GetTrackedHostPath(H);
        if (!VregPath.empty())
            return VirtualReg::LocalRegPathToNtPath(VregPath);
        return L"";
    }

    auto* HostPath = UcPtr((PWSTR)GuestOrRawPath);
    if (!HostPath)
        return L"";

    ULONG BaseRel = RelativeTo & ~(kRtlRegistryOptional | kRtlRegistryHandle);
    switch (BaseRel) {
    case 0: // RTL_REGISTRY_ABSOLUTE
        return std::wstring(HostPath);
    case 1: // RTL_REGISTRY_SERVICES
        return std::wstring(L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\") + HostPath;
    case 2: // RTL_REGISTRY_CONTROL
        return std::wstring(L"\\Registry\\Machine\\System\\CurrentControlSet\\Control\\") + HostPath;
    case 3: // RTL_REGISTRY_WINDOWS_NT
        return std::wstring(L"\\Registry\\Machine\\Software\\Microsoft\\Windows NT\\CurrentVersion\\") + HostPath;
    case 4: // RTL_REGISTRY_DEVICEMAP
        return std::wstring(L"\\Registry\\Machine\\Hardware\\DeviceMap\\") + HostPath;
    case 5: // RTL_REGISTRY_USER
        return std::wstring(L"\\Registry\\User\\.DEFAULT\\") + HostPath;
    default:
        return L"";
    }
}

static bool ReadRegistryValueOverlay(const std::wstring& NtKeyPath, const wchar_t* ValName,
    ULONG& OutType, std::vector<uint8_t>& OutData) {
    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(NtKeyPath.c_str());
    if (!LocalRegPath.empty()) {
        if (VirtualReg::IsKeyDeleted(LocalRegPath) || VirtualReg::IsValueDeleted(LocalRegPath, ValName))
            return false;
        ULONG StoredType = 0, StoredSize = 0;
        if (VirtualReg::ReadValueRaw(LocalRegPath, ValName, &StoredType, nullptr, 0, &StoredSize)) {
            OutType = StoredType;
            OutData.assign(StoredSize, 0);
            if (StoredSize > 0) {
                VirtualReg::ReadValueRaw(LocalRegPath, ValName, &StoredType, OutData.data(), StoredSize, &StoredSize);
            }
            return true;
        }
    }

    HKEY RootKey = nullptr;
    std::wstring SubKey;
    if (!NtPathToWin32ReadOnly(NtKeyPath, RootKey, SubKey))
        return false;

    HKEY HKey = nullptr;
    if (RegOpenKeyExW(RootKey, SubKey.c_str(), 0, KEY_READ, &HKey) != ERROR_SUCCESS)
        return false;

    DWORD Type = 0, Size = 0;
    const wchar_t* QueryVal = (ValName && ValName[0]) ? ValName : nullptr;
    LONG Res = RegQueryValueExW(HKey, QueryVal, nullptr, &Type, nullptr, &Size);
    if (Res == ERROR_SUCCESS) {
        OutType = Type;
        OutData.assign(Size, 0);
        if (Size > 0) {
            Res = RegQueryValueExW(HKey, QueryVal, nullptr, &Type, OutData.data(), &Size);
        }
    }
    RegCloseKey(HKey);
    return (Res == ERROR_SUCCESS);
}

static void EnumerateRegistryValueNamesOverlay(const std::wstring& NtKeyPath, std::vector<std::wstring>& OutNames) {
    OutNames.clear();
    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(NtKeyPath.c_str());
    if (!LocalRegPath.empty() && VirtualReg::IsKeyDeleted(LocalRegPath))
        return;

    auto ToLower = [](const std::wstring& S) {
        std::wstring R = S;
        for (wchar_t& C : R) C = (wchar_t)towlower(C);
        return R;
    };

    std::map<std::wstring, std::wstring> Merged;
    HKEY RootKey = nullptr;
    std::wstring SubKey;
    if (NtPathToWin32ReadOnly(NtKeyPath, RootKey, SubKey)) {
        HKEY HKey = nullptr;
        if (RegOpenKeyExW(RootKey, SubKey.c_str(), 0, KEY_READ, &HKey) == ERROR_SUCCESS) {
            std::vector<wchar_t> NameBuf(16384, L'\0');
            for (DWORD Idx = 0; Idx < 65536u; ++Idx) {
                DWORD NameChars = (DWORD)(NameBuf.size() - 1);
                LONG Res = RegEnumValueW(HKey, Idx, NameBuf.data(), &NameChars, nullptr, nullptr, nullptr, nullptr);
                if (Res != ERROR_SUCCESS)
                    break;
                std::wstring VName(NameBuf.data(), NameChars);
                if (!LocalRegPath.empty() && VirtualReg::IsValueDeleted(LocalRegPath, VName.c_str()))
                    continue;
                Merged[ToLower(VName)] = VName;
            }
            RegCloseKey(HKey);
        }
    }

    if (!LocalRegPath.empty() && VirtualReg::KeyExistsLocally(LocalRegPath)) {
        std::error_code Ec;
        for (const auto& DirEnt : std::filesystem::directory_iterator(LocalRegPath, Ec)) {
            if (DirEnt.is_directory()) continue;
            std::wstring Fn = DirEnt.path().filename().wstring();
            if (Fn.size() <= 7 || _wcsicmp(Fn.c_str() + (Fn.size() - 7), L".regval") != 0)
                continue;
            std::wstring RawStem = Fn.substr(0, Fn.size() - 7);
            std::wstring VName = (_wcsicmp(RawStem.c_str(), L"(Default)") == 0) ? L"" : RawStem;
            if (VirtualReg::IsValueDeleted(LocalRegPath, VName.c_str()))
                continue;
            Merged[ToLower(VName)] = VName;
        }
    }

    OutNames.reserve(Merged.size());
    for (auto& Kv : Merged) {
        OutNames.push_back(std::move(Kv.second));
    }
}

static NTSTATUS InvokeGuestQueryRoutine(uint64_t RoutineUc, const wchar_t* ValName,
    ULONG ValType, const void* ValData, ULONG ValLen, uint64_t ContextUc, uint64_t EntryContextUc) {
    uc_engine* ActiveUc = UnicornThread::GetCurrentEngine();
    if (!ActiveUc) ActiveUc = UnicornEmu::PrimaryEngine;
    if (!ActiveUc)
        return (NTSTATUS)0xC000009A; // STATUS_INSUFFICIENT_RESOURCES

    size_t NameBytes = ValName ? ((wcslen(ValName) + 1) * sizeof(wchar_t)) : sizeof(wchar_t);
    size_t ScratchBytes = ((NameBytes + 15) & ~15ULL) + ((size_t)ValLen + 16);
    uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(ActiveUc, (uint32_t)ScratchBytes, 'bcbR');
    auto* ScratchHost = ScratchUc ? (uint8_t*)UnicornMem::UcToHost(ScratchUc) : nullptr;
    if (!ScratchUc || !ScratchHost) {
        if (ScratchUc) UnicornMem::FreePool(ActiveUc, ScratchUc);
        return (NTSTATUS)0xC000009A;
    }

    memset(ScratchHost, 0, ScratchBytes);
    if (ValName)
        memcpy(ScratchHost, ValName, NameBytes);
    uint64_t NameUc = ScratchUc;
    uint64_t DataOff = (NameBytes + 15) & ~15ULL;
    uint64_t DataUc = (ValLen > 0 || ValData) ? (ScratchUc + DataOff) : 0;
    if (ValData && ValLen > 0)
        memcpy(ScratchHost + DataOff, ValData, ValLen);

    uint64_t RetRax = 0;
    bool Ok = UnicornEmu::InvokeGuestFunction(
        RoutineUc,
        NameUc,
        (uint64_t)ValType,
        DataUc,
        (uint64_t)ValLen,
        6,
        &RetRax,
        0xFFu,
        0xFFFFFFFFu,
        0x20000ULL,
        ContextUc,
        EntryContextUc);

    UnicornMem::FreePool(ActiveUc, ScratchUc);
    return Ok ? (NTSTATUS)(uint32_t)RetRax : (NTSTATUS)0xC0000001;
}

static NTSTATUS WriteDirectRegistryValue(uint64_t EntryContextUc, ULONG Flags, ULONG ValType, const uint8_t* ValData, ULONG ValSize) {
    if (!EntryContextUc)
        return (NTSTATUS)0xC000000D; // STATUS_INVALID_PARAMETER
    auto* HostDst = (uint8_t*)UnicornMem::UcToHost(EntryContextUc);
    if (!HostDst)
        return (NTSTATUS)0xC0000005; // STATUS_ACCESS_VIOLATION

    if (ValType == REG_SZ || ValType == REG_EXPAND_SZ ||
        (ValType == REG_MULTI_SZ && (Flags & kRtlQueryNoExpand) != 0)) {
        auto* DestUs = (UNICODE_STRING*)HostDst;
        ULONG StrBytes = ValSize & ~1u;
        while (StrBytes >= sizeof(wchar_t) && ValData && *(const wchar_t*)(ValData + StrBytes - sizeof(wchar_t)) == L'\0') {
            StrBytes -= sizeof(wchar_t);
        }
        ULONG AllocBytes = StrBytes + sizeof(wchar_t);
        if (AllocBytes > 0xFFFEu)
            return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL

        if (!DestUs->Buffer) {
            uint64_t PoolUc = UnicornMem::AllocatePoolWithTag(GetActiveEngine(), AllocBytes, 'vrqR');
            auto* PoolHost = (uint8_t*)UnicornMem::UcToHost(PoolUc);
            if (!PoolUc || !PoolHost)
                return (NTSTATUS)0xC000009A;
            memset(PoolHost, 0, AllocBytes);
            if (ValData && StrBytes > 0)
                memcpy(PoolHost, ValData, StrBytes);
            DestUs->Buffer = (PWSTR)PoolUc;
            DestUs->Length = (USHORT)StrBytes;
            DestUs->MaximumLength = (USHORT)AllocBytes;
            return 0;
        }

        auto* BufHost = (uint8_t*)UnicornMem::UcToHost((uint64_t)DestUs->Buffer);
        if (!BufHost)
            return (NTSTATUS)0xC0000005;
        if (DestUs->MaximumLength < AllocBytes)
            return (NTSTATUS)0xC0000023;
        memset(BufHost, 0, AllocBytes);
        if (ValData && StrBytes > 0)
            memcpy(BufHost, ValData, StrBytes);
        DestUs->Length = (USHORT)StrBytes;
        return 0;
    }

    if (ValType == REG_DWORD && ValSize == sizeof(uint32_t)) {
        *(uint32_t*)HostDst = ValData ? *(const uint32_t*)ValData : 0u;
        return 0;
    }

    if (ValType == REG_QWORD && ValSize == sizeof(uint64_t)) {
        *(uint64_t*)HostDst = ValData ? *(const uint64_t*)ValData : 0ULL;
        return 0;
    }

    int32_t HeaderLen = *(const int32_t*)HostDst;
    if (HeaderLen < 0) {
        ULONG Cap = (ULONG)(-HeaderLen);
        ULONG CopyBytes = (ValSize < Cap) ? ValSize : Cap;
        if (ValData && CopyBytes > 0)
            memcpy(HostDst, ValData, CopyBytes);
        return 0;
    }
    if (HeaderLen > 0) {
        ULONG Cap = (ULONG)HeaderLen;
        if (Cap < 2 * sizeof(ULONG))
            return (NTSTATUS)0xC0000023;
        ULONG MaxData = Cap - 2 * sizeof(ULONG);
        ULONG CopyBytes = (ValSize < MaxData) ? ValSize : MaxData;
        WriteLe<ULONG>(HostDst + 0, static_cast<ULONG>(CopyBytes));
        WriteLe<ULONG>(HostDst + 4, static_cast<ULONG>(ValType));
        if (ValData && CopyBytes > 0)
            memcpy(HostDst + 8, ValData, CopyBytes);
        return (ValSize > MaxData) ? (NTSTATUS)0x80000005 : 0; // STATUS_BUFFER_OVERFLOW or SUCCESS
    }

    if (ValData && ValSize <= sizeof(uint64_t)) {
        memcpy(HostDst, ValData, ValSize);
    }
    return 0;
}

} // namespace

NTSTATUS h_RtlWriteRegistryValue(ULONG RelativeTo, PCWSTR Path, PCWSTR ValueName, ULONG ValueType, PVOID ValueData, ULONG ValueLength) {
    auto HostValName = UcPtr((PWSTR)ValueName);
    auto HostValData = UcPtr(ValueData);
    std::wstring FullNtPath = ResolveRelativeNtRegPath(RelativeTo, Path);
    Logger::Log("{CYN}\tRtlWriteRegistryValue (hermetic VReg): %ls - %ls type=%u len=%u{RESET}\n",
        FullNtPath.empty() ? L"(invalid)" : FullNtPath.c_str(),
        HostValName ? HostValName : L"(Default)", ValueType, ValueLength);

    if (FullNtPath.empty())
        return (NTSTATUS)0xC000000D;

    std::wstring ValNameStr = HostValName ? std::wstring(HostValName) : L"";
    auto CmPre = CmCallbackManager::NotifyPreSetValueKey(nullptr, FullNtPath, ValNameStr, 0, ValueType, HostValData, ValueLength);
    if (CmPre.ShouldAbort()) return CmPre.Status;

    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(FullNtPath.c_str());
    if (LocalRegPath.empty())
        return CmCallbackManager::NotifyPostSetValueKey(CmPre, (NTSTATUS)0xC000003A);

    NTSTATUS St = VirtualReg::WriteValueToFile(LocalRegPath, HostValName, ValueType, HostValData, ValueLength) ? 0 : (NTSTATUS)0xC0000001;
    return CmCallbackManager::NotifyPostSetValueKey(CmPre, St);
}

NTSTATUS h_RtlDeleteRegistryValue(ULONG RelativeTo, PCWSTR Path, PCWSTR ValueName) {
    auto HostValName = UcPtr((PWSTR)ValueName);
    std::wstring FullNtPath = ResolveRelativeNtRegPath(RelativeTo, Path);
    Logger::Log("{CYN}\tRtlDeleteRegistryValue (hermetic VReg): %ls \\ %ls{RESET}\n",
        FullNtPath.empty() ? L"(invalid)" : FullNtPath.c_str(),
        HostValName ? HostValName : L"(Default)");

    if (FullNtPath.empty())
        return (NTSTATUS)0xC000000D;

    std::wstring ValNameStr = HostValName ? std::wstring(HostValName) : L"";
    auto CmPre = CmCallbackManager::NotifyPreDeleteValueKey(nullptr, FullNtPath, ValNameStr);
    if (CmPre.ShouldAbort()) return CmPre.Status;

    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(FullNtPath.c_str());
    if (LocalRegPath.empty())
        return CmCallbackManager::NotifyPostDeleteValueKey(CmPre, (NTSTATUS)0xC000003A);

    ULONG ValType = 0;
    std::vector<uint8_t> ValData;
    bool Exists = ReadRegistryValueOverlay(FullNtPath, HostValName, ValType, ValData);
    if (!Exists)
        return CmCallbackManager::NotifyPostDeleteValueKey(CmPre, (NTSTATUS)0xC0000034L); // STATUS_OBJECT_NAME_NOT_FOUND
    VirtualReg::DeleteValueFile(LocalRegPath, HostValName);
    return CmCallbackManager::NotifyPostDeleteValueKey(CmPre, 0);
}

NTSTATUS h_RtlCreateRegistryKey(ULONG RelativeTo, PWSTR Path) {
    std::wstring FullNtPath = ResolveRelativeNtRegPath(RelativeTo, Path);
    if (FullNtPath.empty())
        return (NTSTATUS)0xC000000D;
    auto CmPre = CmCallbackManager::NotifyPreCreateOrOpenKeyEx(true, FullNtPath.c_str(), KEY_ALL_ACCESS);
    if (CmPre.ShouldAbort()) return CmPre.Status;
    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(FullNtPath.c_str());
    if (LocalRegPath.empty())
        return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, FullNtPath, (NTSTATUS)0xC000003A);
    std::error_code Ec;
    std::filesystem::create_directories(LocalRegPath, Ec);
    DeleteFileW((LocalRegPath + L"\\.keydel").c_str());
    return CmCallbackManager::NotifyPostCreateOrOpenKeyEx(CmPre, nullptr, FullNtPath, Ec ? (NTSTATUS)0xC0000001 : 0);
}

NTSTATUS h_RtlCheckRegistryKey(ULONG RelativeTo, PWSTR Path) {
    std::wstring FullNtPath = ResolveRelativeNtRegPath(RelativeTo, Path);
    if (FullNtPath.empty())
        return (NTSTATUS)0xC000000D;
    std::wstring LocalRegPath = VirtualReg::NtRegPathToLocalW(FullNtPath.c_str());
    if (!LocalRegPath.empty()) {
        if (VirtualReg::IsKeyDeleted(LocalRegPath))
            return (NTSTATUS)0xC0000034;
        if (VirtualReg::KeyExistsLocally(LocalRegPath))
            return 0;
    }
    HKEY RootKey = nullptr;
    std::wstring SubKey;
    if (NtPathToWin32ReadOnly(FullNtPath, RootKey, SubKey)) {
        HKEY HKey = nullptr;
        if (RegOpenKeyExW(RootKey, SubKey.c_str(), 0, KEY_READ, &HKey) == ERROR_SUCCESS) {
            RegCloseKey(HKey);
            return 0;
        }
    }
    return (NTSTATUS)0xC0000034;
}

NTSTATUS h_RtlQueryRegistryValues(ULONG RelativeTo, PCWSTR Path, PVOID QueryTable, PVOID Context, PVOID Environment) {
    (void)Environment;
    if (!QueryTable)
        return (NTSTATUS)0xC000000D;

    std::wstring BaseNtPath = ResolveRelativeNtRegPath(RelativeTo, Path);
    Logger::Log("{CYN}\tRtlQueryRegistryValues: %ls{RESET}\n", BaseNtPath.empty() ? L"(invalid)" : BaseNtPath.c_str());
    if (BaseNtPath.empty())
        return (NTSTATUS)0xC0000034;

    if ((RelativeTo & kRtlRegistryOptional) == 0) {
        std::wstring BaseLocal = VirtualReg::NtRegPathToLocalW(BaseNtPath.c_str());
        bool BaseExists = (!BaseLocal.empty() && VirtualReg::KeyExistsLocally(BaseLocal));
        if (!BaseExists && (BaseLocal.empty() || !VirtualReg::IsKeyDeleted(BaseLocal))) {
            HKEY RootKey = nullptr;
            std::wstring SubKey;
            if (NtPathToWin32ReadOnly(BaseNtPath, RootKey, SubKey)) {
                HKEY HKey = nullptr;
                if (RegOpenKeyExW(RootKey, SubKey.c_str(), 0, KEY_READ, &HKey) == ERROR_SUCCESS) {
                    RegCloseKey(HKey);
                    BaseExists = true;
                }
            }
        }
        if (!BaseExists)
            return (NTSTATUS)0xC0000034;
    }

    std::wstring CurrentNtPath = BaseNtPath;
    auto* TableHost = (const KevlarRtlQueryRegistryTableEntry*)UnicornMem::UcToHost((uint64_t)QueryTable);
    if (!TableHost)
        return (NTSTATUS)0xC0000005;

    for (size_t Idx = 0; Idx < 256; ++Idx) {
        const auto& Entry = TableHost[Idx];
        if (Entry.QueryRoutine == 0 && Entry.Name == 0 &&
            (Entry.Flags & (kRtlQuerySubkey | kRtlQueryDirect)) == 0) {
            break;
        }

        if (Entry.Flags & kRtlQueryTopkey) {
            CurrentNtPath = BaseNtPath;
        }

        const wchar_t* EntryName = Entry.Name ? (const wchar_t*)UnicornMem::UcToHost(Entry.Name) : nullptr;

        if (Entry.Flags & kRtlQuerySubkey) {
            CurrentNtPath = BaseNtPath;
            if (EntryName && EntryName[0]) {
                if (CurrentNtPath.back() != L'\\') CurrentNtPath += L'\\';
                CurrentNtPath += EntryName;
            }
            if (Entry.QueryRoutine == 0)
                continue;
        }

        if ((Entry.Flags & kRtlQueryDirect) && Entry.QueryRoutine != 0)
            return (NTSTATUS)0xC000000D;

        if (Entry.Flags & kRtlQueryNoValue) {
            if (Entry.QueryRoutine != 0) {
                NTSTATUS St = InvokeGuestQueryRoutine(Entry.QueryRoutine, EntryName, REG_NONE, nullptr, 0,
                    (uint64_t)Context, Entry.EntryContext);
                if (St < 0) return St;
            }
            continue;
        }

        if (!EntryName) {
            // Enumerate all merged COW overlay values (host read-only minus .regdel + local VReg) when Name == NULL
            if (Entry.Flags & kRtlQueryDirect)
                return (NTSTATUS)0xC000000D;
            if (Entry.QueryRoutine != 0) {
                std::vector<std::wstring> MergedNames;
                EnumerateRegistryValueNamesOverlay(CurrentNtPath, MergedNames);
                for (const auto& VName : MergedNames) {
                    ULONG VType = 0;
                    std::vector<uint8_t> VData;
                    if (!ReadRegistryValueOverlay(CurrentNtPath, VName.c_str(), VType, VData))
                        continue;
                    if (Entry.Flags & kRtlQueryDelete) {
                        std::wstring LocalPath = VirtualReg::NtRegPathToLocalW(CurrentNtPath.c_str());
                        if (!LocalPath.empty())
                            VirtualReg::DeleteValueFile(LocalPath, VName.c_str());
                    }
                    if (VType == REG_MULTI_SZ && (Entry.Flags & kRtlQueryNoExpand) == 0 && VData.size() >= sizeof(wchar_t)) {
                        const wchar_t* Cur = (const wchar_t*)VData.data();
                        const wchar_t* End = (const wchar_t*)(VData.data() + (VData.size() & ~size_t(1u)));
                        while (Cur < End && *Cur != L'\0') {
                            const wchar_t* StrStart = Cur;
                            while (Cur < End && *Cur != L'\0') ++Cur;
                            ULONG SubBytes = (ULONG)((Cur - StrStart) * sizeof(wchar_t)) + sizeof(wchar_t);
                            std::vector<uint8_t> SubBuf(SubBytes, 0);
                            memcpy(SubBuf.data(), StrStart, SubBytes - sizeof(wchar_t));
                            NTSTATUS St = InvokeGuestQueryRoutine(Entry.QueryRoutine, VName.c_str(), REG_SZ,
                                SubBuf.data(), SubBytes, (uint64_t)Context, Entry.EntryContext);
                            if (St < 0) return St;
                            if (Cur < End) ++Cur;
                        }
                    } else {
                        NTSTATUS St = InvokeGuestQueryRoutine(Entry.QueryRoutine, VName.c_str(), VType,
                            VData.empty() ? nullptr : VData.data(), (ULONG)VData.size(),
                            (uint64_t)Context, Entry.EntryContext);
                        if (St < 0) return St;
                    }
                }
            }
            continue;
        }

        ULONG ValType = 0;
        std::vector<uint8_t> ValData;
        bool Found = ReadRegistryValueOverlay(CurrentNtPath, EntryName, ValType, ValData);
        const uint8_t* EffectiveData = nullptr;
        ULONG EffectiveLen = 0;

        if (Found) {
            EffectiveData = ValData.empty() ? nullptr : ValData.data();
            EffectiveLen = (ULONG)ValData.size();
            if (Entry.Flags & kRtlQueryDelete) {
                std::wstring LocalPath = VirtualReg::NtRegPathToLocalW(CurrentNtPath.c_str());
                if (!LocalPath.empty())
                    VirtualReg::DeleteValueFile(LocalPath, EntryName);
            }
        } else {
            if (Entry.Flags & kRtlQueryRequired)
                return (NTSTATUS)0xC0000034; // STATUS_OBJECT_NAME_NOT_FOUND
            if (Entry.DefaultType == REG_NONE)
                continue;
            ValType = Entry.DefaultType;
            EffectiveData = Entry.DefaultData ? (const uint8_t*)UnicornMem::UcToHost(Entry.DefaultData) : nullptr;
            EffectiveLen = Entry.DefaultLength;
            if ((ValType == REG_SZ || ValType == REG_EXPAND_SZ) && EffectiveLen == 0 && EffectiveData) {
                EffectiveLen = (ULONG)((wcslen((const wchar_t*)EffectiveData) + 1) * sizeof(wchar_t));
            }
        }

        // Expand REG_MULTI_SZ into one delivery per NUL-terminated string unless RTL_QUERY_REGISTRY_NOEXPAND is set
        if (ValType == REG_MULTI_SZ && (Entry.Flags & kRtlQueryNoExpand) == 0 && EffectiveData && EffectiveLen >= sizeof(wchar_t)) {
            const wchar_t* Cur = (const wchar_t*)EffectiveData;
            const wchar_t* End = (const wchar_t*)(EffectiveData + (EffectiveLen & ~1u));
            while (Cur < End && *Cur != L'\0') {
                const wchar_t* StrStart = Cur;
                while (Cur < End && *Cur != L'\0') ++Cur;
                ULONG SubBytes = (ULONG)((Cur - StrStart) * sizeof(wchar_t)) + sizeof(wchar_t);
                std::vector<uint8_t> SubBuf(SubBytes, 0);
                memcpy(SubBuf.data(), StrStart, SubBytes - sizeof(wchar_t));
                NTSTATUS St = (Entry.Flags & kRtlQueryDirect)
                    ? WriteDirectRegistryValue(Entry.EntryContext, Entry.Flags, REG_SZ, SubBuf.data(), SubBytes)
                    : (Entry.QueryRoutine ? InvokeGuestQueryRoutine(Entry.QueryRoutine, EntryName, REG_SZ,
                        SubBuf.data(), SubBytes, (uint64_t)Context, Entry.EntryContext) : 0);
                if (St < 0) return St;
                if (Cur < End) ++Cur;
            }
            continue;
        }

        NTSTATUS St = 0;
        if (Entry.Flags & kRtlQueryDirect) {
            St = WriteDirectRegistryValue(Entry.EntryContext, Entry.Flags, ValType, EffectiveData, EffectiveLen);
        } else if (Entry.QueryRoutine != 0) {
            St = InvokeGuestQueryRoutine(Entry.QueryRoutine, EntryName, ValType, EffectiveData, EffectiveLen,
                (uint64_t)Context, Entry.EntryContext);
        }
        if (St < 0)
            return St;
    }

    return 0;
}

NTSTATUS h_RtlQueryRegistryValuesEx(ULONG RelativeTo, PCWSTR Path, PVOID QueryTable, PVOID Context, PVOID Environment) {
    return h_RtlQueryRegistryValues(RelativeTo, Path, QueryTable, Context, Environment);
}
