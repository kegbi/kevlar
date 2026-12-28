#include "api/ob/ob_directory.h"
#include "api/io/io_device.h"
#include "api/ke/ke_event.h"
#include "api/nt/nt_memory.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/object/handle_manager.h"
#include "core/process/unicorn_threading.h"
#include "core/registry/virtual_fs.h"
#include <algorithm>
#include <cwctype>
#include <cstring>
#include <istream>
#include <ostream>
#include <mutex>
#include <set>
#include <unordered_map>
#include <vector>

namespace {

struct DirHandleRecord {
    std::wstring CanonicalDir;
    uint32_t Cursor = 0;
};

struct NamedEventRecord {
    uint64_t EvUc = 0;
    HANDLE WinHandle = nullptr;
    std::wstring FullPath;
    bool Permanent = false;
    bool TemporaryMarked = false;
    uint32_t OpenCount = 0;
};

struct ObjectPathPair {
    std::wstring NtPath;
    std::wstring DosPath;
};

struct DirEntryPair {
    std::wstring Name;
    std::wstring TypeName;
};

std::mutex gObjDirMu;
std::unordered_map<uint64_t, DirHandleRecord> gDirHandles;
std::set<std::wstring> gCustomDirsLower;
std::set<std::wstring> gCustomDirPermanent;
std::set<std::wstring> gCustomDirTemporary;
std::unordered_map<std::wstring, std::wstring> gCustomDirDisplay;
std::set<std::wstring> gRegisteredDrivers;
uint64_t gNextDirHandle = 0xD1E00001ULL;

std::mutex gNamedEventMu;
std::unordered_map<std::wstring, NamedEventRecord> gNamedEvents;

std::mutex gObjPathMu;
std::unordered_map<uint64_t, ObjectPathPair> gObjectPaths;

std::wstring ToLowerW(std::wstring S) {
    for (wchar_t& C : S) C = (wchar_t)towlower(C);
    return S;
}

std::wstring NormalizeNtDirPath(const std::wstring& Raw, std::wstring* OutDisplay = nullptr) {
    std::wstring P = Raw;
    for (wchar_t& C : P) {
        if (C == L'/') C = L'\\';
    }
    while (P.size() > 1 && P.back() == L'\\') {
        P.pop_back();
    }
    if (P.empty())
        return L"";
    if (_wcsicmp(P.c_str(), L"\\??") == 0 || _wcsicmp(P.c_str(), L"\\DosDevices") == 0 ||
        _wcsicmp(P.c_str(), L"\\GLOBAL??") == 0) {
        if (OutDisplay) *OutDisplay = L"\\GLOBAL??";
        return L"\\global??";
    }
    if (OutDisplay) *OutDisplay = P;
    return ToLowerW(P);
}

std::wstring NormalizeEventKey(const std::wstring& Raw, std::wstring& OutDisplay) {
    std::wstring Clean = Raw;
    for (wchar_t& C : Clean) {
        if (C == L'/') C = L'\\';
    }
    while (Clean.size() > 1 && Clean.back() == L'\\') {
        Clean.pop_back();
    }
    if (!Clean.empty() && Clean[0] != L'\\') {
        Clean = L"\\BaseNamedObjects\\" + Clean;
    }
    OutDisplay = Clean;
    return ToLowerW(Clean);
}

bool IsBuiltInDirectoryLower(const std::wstring& Low) {
    static const wchar_t* const kDirs[] = {
        L"\\", L"\\device", L"\\driver", L"\\global??",
        L"\\basenamedobjects", L"\\kernelobjects", L"\\knowndlls",
        L"\\knowndlls32", L"\\objecttypes", L"\\callback",
        L"\\filesystem", L"\\arcname"
    };
    for (const wchar_t* D : kDirs) {
        if (Low == D) return true;
    }
    return false;
}

bool ExtractDirectChildOfDir(const std::wstring& FullPath, const std::wstring& ParentLower, std::wstring& OutChild) {
    OutChild.clear();
    std::wstring Clean = FullPath;
    for (wchar_t& C : Clean) {
        if (C == L'/') C = L'\\';
    }
    while (Clean.size() > 1 && Clean.back() == L'\\') Clean.pop_back();
    if (Clean.size() <= 1 || Clean[0] != L'\\') return false;

    if (_wcsnicmp(Clean.c_str(), L"\\DosDevices\\", 12) == 0 || _wcsnicmp(Clean.c_str(), L"\\??\\", 4) == 0) {
        size_t Pfx = (_wcsnicmp(Clean.c_str(), L"\\DosDevices\\", 12) == 0) ? 12 : 4;
        Clean = L"\\GLOBAL??\\" + Clean.substr(Pfx);
    }

    size_t LastSlash = Clean.find_last_of(L'\\');
    if (LastSlash == std::wstring::npos) return false;
    std::wstring Parent = (LastSlash == 0) ? L"\\" : Clean.substr(0, LastSlash);
    if (ToLowerW(Parent) != ParentLower)
        return false;
    OutChild = Clean.substr(LastSlash + 1);
    return !OutChild.empty();
}

void BuildDirectoryEntries(const std::wstring& DirLow, std::vector<DirEntryPair>& Out) {
    Out.clear();
    std::set<std::wstring> SeenLower;
    auto Add = [&](const std::wstring& Name, const wchar_t* Type) {
        if (Name.empty()) return;
        std::wstring Key = ToLowerW(Name) + L"|" + ToLowerW(Type);
        if (SeenLower.insert(Key).second) {
            Out.push_back({ Name, Type });
        }
    };

    if (DirLow == L"\\") {
        Add(L"Device", L"Directory");
        Add(L"Driver", L"Directory");
        Add(L"GLOBAL??", L"Directory");
        Add(L"DosDevices", L"SymbolicLink");
        Add(L"BaseNamedObjects", L"Directory");
        Add(L"KernelObjects", L"Directory");
        Add(L"KnownDlls", L"Directory");
        Add(L"KnownDlls32", L"Directory");
        Add(L"ObjectTypes", L"Directory");
        Add(L"Callback", L"Directory");
        Add(L"FileSystem", L"Directory");
        Add(L"ArcName", L"Directory");
        Add(L"SystemRoot", L"SymbolicLink");
    } else if (DirLow == L"\\device") {
        {
            std::lock_guard<std::mutex> DGuard(DeviceTracker::DeviceLock);
            for (const auto& Dev : DeviceTracker::Devices) {
                std::wstring Child;
                if (ExtractDirectChildOfDir(Dev.DeviceName, L"\\device", Child)) {
                    Add(Child, L"Device");
                }
            }
        }
        Add(L"PhysicalMemory", L"Section");
        static const wchar_t* const kSysDevs[] = {
            L"HarddiskVolume3", L"Harddisk0", L"Null", L"Beep", L"KsecDD",
            L"CNG", L"Afd", L"Tcp", L"Udp", L"Ip", L"Ip6", L"Nsi",
            L"MountPointManager", L"ConDrv"
        };
        for (const wchar_t* D : kSysDevs) Add(D, L"Device");
    } else if (DirLow == L"\\driver") {
        if (const auto* HostDrv = (const _DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC)) {
            if (HostDrv->DriverName.Buffer && HostDrv->DriverName.Length >= 2) {
                if (const auto* HostBuf = (const wchar_t*)UnicornMem::UcToHost((uint64_t)HostDrv->DriverName.Buffer)) {
                    std::wstring Full(HostBuf, HostDrv->DriverName.Length / sizeof(wchar_t));
                    std::wstring Child;
                    if (ExtractDirectChildOfDir(Full, L"\\driver", Child)) Add(Child, L"Driver");
                }
            }
        }
        {
            std::lock_guard<std::mutex> Guard(gObjDirMu);
            for (const auto& Drv : gRegisteredDrivers) {
                std::wstring Child;
                if (ExtractDirectChildOfDir(Drv, L"\\driver", Child)) Add(Child, L"Driver");
            }
        }
        static const wchar_t* const kSysDrvs[] = {
            L"ACPI", L"pci", L"disk", L"partmgr", L"volmgr", L"mountmgr",
            L"stornvme", L"storahci", L"KSecDD", L"CNG", L"Tcpip",
            L"AFD", L"NDIS", L"FltMgr", L"Wdf01000"
        };
        for (const wchar_t* D : kSysDrvs) Add(D, L"Driver");
    } else if (DirLow == L"\\global??") {
        {
            std::lock_guard<std::mutex> DGuard(DeviceTracker::DeviceLock);
            for (const auto& Dev : DeviceTracker::Devices) {
                std::wstring Child;
                if (ExtractDirectChildOfDir(Dev.SymLinkName, L"\\global??", Child)) {
                    Add(Child, L"SymbolicLink");
                }
            }
        }
        static const wchar_t* const kLinks[] = {
            L"C:", L"PhysicalDrive0", L"GLOBALROOT", L"NUL", L"MountPointManager"
        };
        for (const wchar_t* L : kLinks) Add(L, L"SymbolicLink");
    } else if (DirLow == L"\\knowndlls" || DirLow == L"\\knowndlls32") {
        static const wchar_t* const kDlls[] = {
            L"ntdll.dll", L"kernel32.dll", L"kernelbase.dll", L"user32.dll", L"advapi32.dll"
        };
        for (const wchar_t* D : kDlls) Add(D, L"Section");
        Add(L"KnownDllPath", L"SymbolicLink");
    } else if (DirLow == L"\\basenamedobjects" || DirLow == L"\\kernelobjects") {
        if (DirLow == L"\\kernelobjects") {
            Add(L"HighMemoryCondition", L"Event");
            Add(L"LowMemoryCondition", L"Event");
            Add(L"SystemErrorPortReady", L"Event");
        }
        {
            std::lock_guard<std::mutex> EvGuard(gNamedEventMu);
            for (const auto& [Key, Rec] : gNamedEvents) {
                (void)Key;
                std::wstring Child;
                if (ExtractDirectChildOfDir(Rec.FullPath, DirLow, Child)) Add(Child, L"Event");
            }
        }
        std::vector<std::wstring> SecNames;
        SectionHandleManager::CollectNamedSections(SecNames);
        for (const auto& S : SecNames) {
            std::wstring Child;
            if (ExtractDirectChildOfDir(S, DirLow, Child)) Add(Child, L"Section");
        }
    } else if (DirLow == L"\\objecttypes") {
        static const wchar_t* const kTypes[] = {
            L"Directory", L"SymbolicLink", L"Process", L"Thread", L"Job",
            L"Driver", L"Device", L"File", L"Section", L"Event", L"Mutant",
            L"Semaphore", L"Timer", L"Key", L"Token", L"Callback"
        };
        for (const wchar_t* T : kTypes) Add(T, L"Type");
    } else if (DirLow == L"\\callback") {
        Add(L"PowerState", L"Callback");
        Add(L"ProcessorAdd", L"Callback");
        Add(L"SetSystemTime", L"Callback");
    } else if (DirLow == L"\\filesystem") {
        Add(L"Ntfs", L"Driver");
        Add(L"Fastfat", L"Driver");
        Add(L"Npfs", L"Driver");
        Add(L"Msfs", L"Driver");
    }

    // Include custom subdirectories and named events/sections created inside custom directories
    {
        std::lock_guard<std::mutex> Guard(gObjDirMu);
        for (const auto& [LowSub, DispSub] : gCustomDirDisplay) {
            (void)LowSub;
            std::wstring Child;
            if (ExtractDirectChildOfDir(DispSub, DirLow, Child)) Add(Child, L"Directory");
        }
    }
    if (DirLow != L"\\basenamedobjects" && DirLow != L"\\kernelobjects") {
        {
            std::lock_guard<std::mutex> EvGuard(gNamedEventMu);
            for (const auto& [Key, Rec] : gNamedEvents) {
                (void)Key;
                std::wstring Child;
                if (ExtractDirectChildOfDir(Rec.FullPath, DirLow, Child)) Add(Child, L"Event");
            }
        }
        std::vector<std::wstring> SecNames;
        SectionHandleManager::CollectNamedSections(SecNames);
        for (const auto& S : SecNames) {
            std::wstring Child;
            if (ExtractDirectChildOfDir(S, DirLow, Child)) Add(Child, L"Section");
        }
    }
}

} // namespace

namespace ObjectDirectoryManager {

bool IsDirectoryHandle(HANDLE Handle) {
    if (!Handle) return false;
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    return gDirHandles.count((uint64_t)(uintptr_t)Handle) != 0;
}

void FreeDirectoryHandle(HANDLE Handle) {
    if (!Handle) return;
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    auto It = gDirHandles.find((uint64_t)(uintptr_t)Handle);
    if (It == gDirHandles.end()) return;
    std::wstring CanonicalDir = It->second.CanonicalDir;
    gDirHandles.erase(It);
    if (!CanonicalDir.empty() && gCustomDirTemporary.count(CanonicalDir) != 0) {
        bool StillOpen = false;
        for (const auto& [HKey, Rec] : gDirHandles) {
            (void)HKey;
            if (Rec.CanonicalDir == CanonicalDir) {
                StillOpen = true;
                break;
            }
        }
        if (!StillOpen) {
            gCustomDirsLower.erase(CanonicalDir);
            gCustomDirDisplay.erase(CanonicalDir);
            gCustomDirPermanent.erase(CanonicalDir);
            gCustomDirTemporary.erase(CanonicalDir);
        }
    }
}

bool IsPermanentDirectory(HANDLE Handle) {
    if (!Handle) return false;
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    auto It = gDirHandles.find((uint64_t)(uintptr_t)Handle);
    return It != gDirHandles.end() && gCustomDirPermanent.count(It->second.CanonicalDir) != 0;
}

bool MakeDirectoryTemporary(HANDLE Handle) {
    if (!Handle) return false;
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    auto It = gDirHandles.find((uint64_t)(uintptr_t)Handle);
    if (It == gDirHandles.end()) return false;
    if (!It->second.CanonicalDir.empty()) {
        gCustomDirPermanent.erase(It->second.CanonicalDir);
        gCustomDirTemporary.insert(It->second.CanonicalDir);
    }
    return true;
}

std::wstring GetDirectoryPath(HANDLE Handle) {
    if (!Handle) return L"";
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    auto It = gDirHandles.find((uint64_t)(uintptr_t)Handle);
    if (It == gDirHandles.end()) return L"";
    auto DispIt = gCustomDirDisplay.find(It->second.CanonicalDir);
    if (DispIt != gCustomDirDisplay.end()) return DispIt->second;
    if (It->second.CanonicalDir == L"\\global??") return L"\\GLOBAL??";
    if (It->second.CanonicalDir == L"\\device") return L"\\Device";
    if (It->second.CanonicalDir == L"\\driver") return L"\\Driver";
    if (It->second.CanonicalDir == L"\\basenamedobjects") return L"\\BaseNamedObjects";
    if (It->second.CanonicalDir == L"\\kernelobjects") return L"\\KernelObjects";
    if (It->second.CanonicalDir == L"\\knowndlls") return L"\\KnownDlls";
    if (It->second.CanonicalDir == L"\\knowndlls32") return L"\\KnownDlls32";
    return It->second.CanonicalDir;
}

NTSTATUS ResolveRootedNtPath(OBJECT_ATTRIBUTES* GuestOa, std::wstring& OutPath, ULONG* OutAttrs) {
    OutPath.clear();
    if (OutAttrs) *OutAttrs = 0;
    if (!GuestOa) return STATUS_SUCCESS;
    auto* HostOa = UcPtr(GuestOa);
    if (!HostOa) return STATUS_INVALID_PARAMETER;
    if (OutAttrs) *OutAttrs = HostOa->Attributes;

    std::wstring Rel;
    if (HostOa->ObjectName) {
        if (auto* HostUs = UcPtr(HostOa->ObjectName)) {
            if (HostUs->Buffer && HostUs->Length >= sizeof(wchar_t)) {
                if (auto* HostBuf = UcPtr(HostUs->Buffer)) {
                    Rel.assign(HostBuf, HostUs->Length / sizeof(wchar_t));
                }
            }
        }
    }

    if (!HostOa->RootDirectory) {
        OutPath = std::move(Rel);
        return STATUS_SUCCESS;
    }

    if (!Rel.empty() && Rel[0] == L'\\') {
        return (NTSTATUS)0xC000003BL; // STATUS_OBJECT_PATH_SYNTAX_BAD
    }

    HANDLE RootDir = HostOa->RootDirectory;
    std::wstring Base;
    if (IsDirectoryHandle(RootDir)) {
        Base = GetDirectoryPath(RootDir);
        if (Base.empty()) Base = L"\\";
    } else if (VRegHandleManager::IsVRegHandle(RootDir)) {
        Base = VirtualReg::LocalRegPathToNtPath(VRegHandleManager::GetPath(RootDir));
    } else if (std::wstring TrackedReg = VRegHandleManager::GetTrackedHostPath(RootDir); !TrackedReg.empty()) {
        Base = VirtualReg::LocalRegPathToNtPath(TrackedReg);
    } else {
        uint64_t DevUc = 0, FoUc = 0;
        if (DeviceTracker::LookupGuestDeviceHandle(RootDir, DevUc, FoUc)) {
            std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
            for (const auto& Dev : DeviceTracker::Devices) {
                if (Dev.UcAddr == DevUc && !Dev.DeviceName.empty()) {
                    Base = Dev.DeviceName;
                    break;
                }
            }
            if (Base.empty() && FoUc) {
                if (const auto* HostFo = (const _FILE_OBJECT*)UnicornMem::UcToHost(FoUc)) {
                    if (HostFo->FileName.Buffer && HostFo->FileName.Length >= sizeof(wchar_t)) {
                        if (const auto* FnBuf = (const wchar_t*)UnicornMem::UcToHost((uint64_t)HostFo->FileName.Buffer)) {
                            Base.assign(FnBuf, HostFo->FileName.Length / sizeof(wchar_t));
                        }
                    }
                }
            }
        } else if (HandleManager::IsOwnedHostHandle(RootDir)) {
            wchar_t FinalBuf[520] = {};
            DWORD Len = GetFinalPathNameByHandleW(RootDir, FinalBuf, 512, 0);
            if (Len > 0 && Len < 512) {
                std::wstring DosP(FinalBuf, Len);
                if (DosP.rfind(L"\\\\?\\", 0) == 0) DosP = DosP.substr(4);
                Base = L"\\??\\" + DosP;
            }
        }
    }

    if (Base.empty()) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }
    if (Rel.empty()) {
        OutPath = std::move(Base);
    } else if (Base.back() == L'\\') {
        OutPath = Base + Rel;
    } else {
        OutPath = Base + L"\\" + Rel;
    }
    return STATUS_SUCCESS;
}

std::wstring ResolveObjectAttributesNtPath(OBJECT_ATTRIBUTES* GuestOa) {
    std::wstring Out;
    if (ResolveRootedNtPath(GuestOa, Out, nullptr) < 0)
        return L"";
    return Out;
}

void RegisterSyntheticDriverName(const std::wstring& FullDriverPath) {
    if (FullDriverPath.empty()) return;
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    gRegisteredDrivers.insert(FullDriverPath);
}

void RegisterNamedObjectPath(uint64_t GuestObjUc, const std::wstring& NtPath, const std::wstring& DosPath) {
    if (!GuestObjUc) return;
    std::lock_guard<std::mutex> Guard(gObjPathMu);
    gObjectPaths[GuestObjUc] = ObjectPathPair{ NtPath, DosPath };
}

bool LookupNamedObjectPath(uint64_t GuestObjUc, std::wstring& OutNtPath, std::wstring& OutDosPath) {
    OutNtPath.clear();
    OutDosPath.clear();
    if (!GuestObjUc) return false;
    std::lock_guard<std::mutex> Guard(gObjPathMu);
    auto It = gObjectPaths.find(GuestObjUc);
    if (It == gObjectPaths.end()) return false;
    OutNtPath = It->second.NtPath;
    OutDosPath = It->second.DosPath;
    return true;
}

PVOID CreateOrOpenIoNamedEvent(PUNICODE_STRING EventName, PHANDLE EventHandle, _EVENT_TYPE EvType) {
    auto* HostOut = EventHandle ? UcPtr(EventHandle) : nullptr;
    std::wstring RawName;
    if (EventName) {
        if (auto* HostUs = UcPtr(EventName)) {
            if (HostUs->Buffer && HostUs->Length >= sizeof(wchar_t)) {
                if (auto* HostBuf = UcPtr(HostUs->Buffer)) {
                    RawName.assign(HostBuf, HostUs->Length / sizeof(wchar_t));
                }
            }
        }
    }

    if (!RawName.empty()) {
        std::wstring Disp;
        std::wstring Key = NormalizeEventKey(RawName, Disp);
        {
            std::lock_guard<std::mutex> Guard(gNamedEventMu);
            auto It = gNamedEvents.find(Key);
            if (It != gNamedEvents.end() && It->second.EvUc != 0) {
                It->second.OpenCount++;
                if (HostOut) *HostOut = It->second.WinHandle ? It->second.WinHandle : (HANDLE)It->second.EvUc;
                return (PVOID)It->second.EvUc;
            }
        }

        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        uint64_t EvUc = UnicornMem::AllocateVariable(Uc, sizeof(_KEVENT), "IoNamedEvent");
        if (!EvUc) return nullptr;
        h_KeInitializeEvent((_KEVENT*)EvUc, EvType, TRUE);
        HANDLE WinEv = (HANDLE)HandleManager::GetHandle((uintptr_t)EvUc);
        {
            std::lock_guard<std::mutex> Guard(gNamedEventMu);
            gNamedEvents[Key] = NamedEventRecord{ EvUc, WinEv, Disp, false, false, 1u };
        }
        RegisterNamedObjectPath(EvUc, Disp);
        if (HostOut) *HostOut = WinEv ? WinEv : (HANDLE)EvUc;
        return (PVOID)EvUc;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t EvUc = UnicornMem::AllocateVariable(Uc, sizeof(_KEVENT), "IoAnonEvent");
    if (!EvUc) return nullptr;
    h_KeInitializeEvent((_KEVENT*)EvUc, EvType, TRUE);
    if (HostOut) {
        uintptr_t WinEv = HandleManager::GetHandle((uintptr_t)EvUc);
        *HostOut = WinEv ? (HANDLE)WinEv : (HANDLE)EvUc;
    }
    return (PVOID)EvUc;
}

NTSTATUS CreateNamedOrAnonEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, uint32_t EventType, BOOLEAN InitialState) {
    (void)DesiredAccess;
    auto* HostOut = EventHandle ? UcPtr(EventHandle) : nullptr;
    if (!HostOut)
        return STATUS_INVALID_PARAMETER;
    if (EventType > 1u)
        return STATUS_INVALID_PARAMETER;

    ULONG Attrs = 0;
    std::wstring FullName;
    NTSTATUS PathSt = ResolveRootedNtPath(ObjectAttributes, FullName, &Attrs);
    if (PathSt < 0) {
        *HostOut = nullptr;
        return PathSt;
    }

    if (!FullName.empty()) {
        std::wstring Disp;
        std::wstring Key = NormalizeEventKey(FullName, Disp);
        {
            std::lock_guard<std::mutex> Guard(gNamedEventMu);
            auto It = gNamedEvents.find(Key);
            if (It != gNamedEvents.end() && It->second.EvUc != 0) {
                if ((Attrs & 0x80u /*OBJ_OPENIF*/) != 0) {
                    It->second.OpenCount++;
                    *HostOut = It->second.WinHandle ? It->second.WinHandle : (HANDLE)It->second.EvUc;
                    return (NTSTATUS)0x40000000L; // STATUS_OBJECT_NAME_EXISTS
                }
                *HostOut = nullptr;
                return (NTSTATUS)0xC0000035L; // STATUS_OBJECT_NAME_COLLISION
            }
        }

        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        uint64_t EvUc = UnicornMem::AllocateVariable(Uc, sizeof(_KEVENT), "ZwNamedEvent");
        if (!EvUc)
            return (NTSTATUS)0xC000009AL;
        h_KeInitializeEvent((_KEVENT*)EvUc, (_EVENT_TYPE)EventType, InitialState);
        HANDLE WinEv = (HANDLE)HandleManager::GetHandle((uintptr_t)EvUc);
        {
            std::lock_guard<std::mutex> Guard(gNamedEventMu);
            gNamedEvents[Key] = NamedEventRecord{ EvUc, WinEv, Disp, (Attrs & 0x10u /*OBJ_PERMANENT*/) != 0, false, 1u };
        }
        RegisterNamedObjectPath(EvUc, Disp);
        *HostOut = WinEv ? WinEv : (HANDLE)EvUc;
        return STATUS_SUCCESS;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t EvUc = UnicornMem::AllocateVariable(Uc, sizeof(_KEVENT), "ZwCreatedEvent");
    if (!EvUc)
        return (NTSTATUS)0xC000009AL;
    h_KeInitializeEvent((_KEVENT*)EvUc, (_EVENT_TYPE)EventType, InitialState);
    uintptr_t WinEv = HandleManager::GetHandle((uintptr_t)EvUc);
    *HostOut = WinEv ? (HANDLE)WinEv : (HANDLE)EvUc;
    return STATUS_SUCCESS;
}

NTSTATUS OpenNamedEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    (void)DesiredAccess;
    auto* HostOut = EventHandle ? UcPtr(EventHandle) : nullptr;
    if (!HostOut)
        return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;

    std::wstring FullName;
    NTSTATUS PathSt = ResolveRootedNtPath(ObjectAttributes, FullName, nullptr);
    if (PathSt < 0)
        return PathSt;
    if (FullName.empty())
        return (NTSTATUS)0xC0000033L; // STATUS_OBJECT_NAME_INVALID

    std::wstring Disp;
    std::wstring Key = NormalizeEventKey(FullName, Disp);
    {
        std::lock_guard<std::mutex> Guard(gNamedEventMu);
        auto It = gNamedEvents.find(Key);
        if (It != gNamedEvents.end() && It->second.EvUc != 0) {
            It->second.OpenCount++;
            *HostOut = It->second.WinHandle ? It->second.WinHandle : (HANDLE)It->second.EvUc;
            return STATUS_SUCCESS;
        }
    }

    // Materialize standard Windows kernel condition events on demand
    if (Key == L"\\kernelobjects\\highmemorycondition" ||
        Key == L"\\kernelobjects\\lowmemorycondition" ||
        Key == L"\\kernelobjects\\systemerrorportready") {
        BOOLEAN InitSig = (Key == L"\\kernelobjects\\highmemorycondition") ? TRUE : FALSE;
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        uint64_t EvUc = UnicornMem::AllocateVariable(Uc, sizeof(_KEVENT), "SysKernelEvent");
        if (!EvUc) return (NTSTATUS)0xC000009AL;
        h_KeInitializeEvent((_KEVENT*)EvUc, NotificationEvent, InitSig);
        HANDLE WinEv = (HANDLE)HandleManager::GetHandle((uintptr_t)EvUc);
        {
            std::lock_guard<std::mutex> Guard(gNamedEventMu);
            gNamedEvents[Key] = NamedEventRecord{ EvUc, WinEv, Disp, false, false, 1u };
        }
        RegisterNamedObjectPath(EvUc, Disp);
        *HostOut = WinEv ? WinEv : (HANDLE)EvUc;
        return STATUS_SUCCESS;
    }

    Logger::Log("{YEL}\tNtOpenEvent: hermetic miss %ls -> STATUS_OBJECT_NAME_NOT_FOUND{RESET}\n", Disp.c_str());
    return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
}

void PrecreateNamedEvent(const std::wstring& NtPath, bool InitialState) {
    if (NtPath.empty()) return;
    std::wstring Disp;
    std::wstring Key = NormalizeEventKey(NtPath, Disp);
    if (Key.empty()) return;
    {
        std::lock_guard<std::mutex> Guard(gNamedEventMu);
        if (gNamedEvents.find(Key) != gNamedEvents.end()) return;
    }
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return;
    uint64_t EvUc = UnicornMem::AllocateVariable(Uc, sizeof(_KEVENT), "PrecreatedNamedEvent");
    if (!EvUc) return;
    h_KeInitializeEvent((_KEVENT*)EvUc, NotificationEvent, InitialState ? TRUE : FALSE);
    HANDLE WinEv = (HANDLE)HandleManager::GetHandle((uintptr_t)EvUc);
    {
        std::lock_guard<std::mutex> Guard(gNamedEventMu);
        gNamedEvents[Key] = NamedEventRecord{ EvUc, WinEv, Disp, false, false, 0u };
    }
    RegisterNamedObjectPath(EvUc, Disp);
    Logger::Log("{CYN}\tPrecreated named event: %ls (signaled=%d handle=0x%llx){RESET}\n",
        Disp.c_str(), InitialState ? 1 : 0, (unsigned long long)(uintptr_t)WinEv);
}

bool LookupEventNameByHandleOrUc(uint64_t HandleOrUc, std::wstring& OutName) {
    OutName.clear();
    if (!HandleOrUc) return false;
    uintptr_t MappedH = HandleManager::GetHandle((uintptr_t)HandleOrUc);
    std::lock_guard<std::mutex> Guard(gNamedEventMu);
    for (const auto& [Key, Rec] : gNamedEvents) {
        (void)Key;
        if (Rec.EvUc == HandleOrUc ||
            (Rec.WinHandle && ((uint64_t)(uintptr_t)Rec.WinHandle == HandleOrUc || (uintptr_t)Rec.WinHandle == MappedH))) {
            OutName = Rec.FullPath;
            return true;
        }
    }
    return false;
}

bool IsPermanentEvent(uint64_t HandleOrUc) {
    if (!HandleOrUc) return false;
    const uintptr_t MappedH = HandleManager::GetHandle((uintptr_t)HandleOrUc);
    std::lock_guard<std::mutex> Guard(gNamedEventMu);
    for (const auto& [Key, Rec] : gNamedEvents) {
        (void)Key;
        if (Rec.EvUc == HandleOrUc ||
            (Rec.WinHandle && ((uint64_t)(uintptr_t)Rec.WinHandle == HandleOrUc || (uintptr_t)Rec.WinHandle == MappedH))) {
            return Rec.Permanent;
        }
    }
    return false;
}

bool MakeEventTemporary(uint64_t HandleOrUc) {
    if (!HandleOrUc) return false;
    const uintptr_t MappedH = HandleManager::GetHandle((uintptr_t)HandleOrUc);
    std::lock_guard<std::mutex> Guard(gNamedEventMu);
    for (auto It = gNamedEvents.begin(); It != gNamedEvents.end(); ++It) {
        auto& Rec = It->second;
        if (Rec.EvUc == HandleOrUc ||
            (Rec.WinHandle && ((uint64_t)(uintptr_t)Rec.WinHandle == HandleOrUc || (uintptr_t)Rec.WinHandle == MappedH))) {
            Rec.Permanent = false;
            Rec.TemporaryMarked = true;
            if (Rec.OpenCount == 0) {
                gNamedEvents.erase(It);
            }
            return true;
        }
    }
    return false;
}

void OnEventHandleClosed(HANDLE Handle) {
    if (!Handle) return;
    const uint64_t Raw = (uint64_t)(uintptr_t)Handle;
    const uintptr_t MappedH = HandleManager::GetHandle((uintptr_t)Handle);
    std::lock_guard<std::mutex> Guard(gNamedEventMu);
    for (auto It = gNamedEvents.begin(); It != gNamedEvents.end(); ++It) {
        auto& Rec = It->second;
        if (Rec.EvUc == Raw ||
            (Rec.WinHandle && ((uint64_t)(uintptr_t)Rec.WinHandle == Raw || (uintptr_t)Rec.WinHandle == MappedH))) {
            if (Rec.OpenCount > 0) {
                Rec.OpenCount--;
            }
            if (Rec.TemporaryMarked && Rec.OpenCount == 0) {
                gNamedEvents.erase(It);
            }
            return;
        }
    }
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gObjDirMu);
        gDirHandles.clear();
        gCustomDirsLower.clear();
        gCustomDirPermanent.clear();
        gCustomDirTemporary.clear();
        gCustomDirDisplay.clear();
        gRegisteredDrivers.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gNamedEventMu);
        gNamedEvents.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gObjPathMu);
        gObjectPaths.clear();
    }
}

} // namespace ObjectDirectoryManager

NTSTATUS h_NtCreateDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    (void)DesiredAccess;
    auto* HostOut = DirectoryHandle ? UcPtr(DirectoryHandle) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;

    ULONG Attrs = 0;
    std::wstring Full;
    NTSTATUS PathSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, Full, &Attrs);
    if (PathSt < 0) {
        *HostOut = nullptr;
        return PathSt;
    }
    if (Full.empty()) {
        std::lock_guard<std::mutex> Guard(gObjDirMu);
        uint64_t H = gNextDirHandle++;
        gDirHandles[H] = DirHandleRecord{ L"", 0 };
        *HostOut = (HANDLE)H;
        return STATUS_SUCCESS;
    }

    std::wstring Disp;
    std::wstring Low = NormalizeNtDirPath(Full, &Disp);
    std::lock_guard<std::mutex> Guard(gObjDirMu);
    bool Exists = IsBuiltInDirectoryLower(Low) || gCustomDirsLower.count(Low) != 0;
    if (Exists && (Attrs & 0x80u /*OBJ_OPENIF*/) == 0) {
        *HostOut = nullptr;
        return (NTSTATUS)0xC0000035L; // STATUS_OBJECT_NAME_COLLISION
    }
    if (!Exists) {
        gCustomDirsLower.insert(Low);
        gCustomDirDisplay[Low] = Disp;
        if ((Attrs & 0x10u /*OBJ_PERMANENT*/) != 0) {
            gCustomDirPermanent.insert(Low);
        }
    }
    uint64_t H = gNextDirHandle++;
    gDirHandles[H] = DirHandleRecord{ Low, 0 };
    *HostOut = (HANDLE)H;
    return Exists ? (NTSTATUS)0x40000000L : STATUS_SUCCESS;
}

NTSTATUS h_NtOpenDirectoryObject(PHANDLE DirectoryHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    (void)DesiredAccess;
    auto* HostOut = DirectoryHandle ? UcPtr(DirectoryHandle) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;

    std::wstring Full;
    NTSTATUS PathSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, Full, nullptr);
    if (PathSt < 0)
        return PathSt;
    if (Full.empty())
        return (NTSTATUS)0xC0000033L; // STATUS_OBJECT_NAME_INVALID

    std::wstring Low = NormalizeNtDirPath(Full);
    Logger::Log("  {GRY}NtOpenDirectoryObject(hermetic): {WHT}%ls{RESET}\n", Full.c_str());

    std::lock_guard<std::mutex> Guard(gObjDirMu);
    if (!IsBuiltInDirectoryLower(Low) && !gCustomDirsLower.count(Low)) {
        return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
    }
    uint64_t H = gNextDirHandle++;
    gDirHandles[H] = DirHandleRecord{ Low, 0 };
    *HostOut = (HANDLE)H;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtQueryDirectoryObject(
    HANDLE DirectoryHandle, PVOID Buffer, ULONG Length, BOOLEAN ReturnSingleEntry,
    BOOLEAN RestartScan, PULONG Context, PULONG ReturnLength)
{
    auto* HostCtx = Context ? UcPtr(Context) : nullptr;
    auto* HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    if (!HostCtx)
        return STATUS_INVALID_PARAMETER;

    std::wstring DirLow;
    {
        std::lock_guard<std::mutex> Guard(gObjDirMu);
        auto It = gDirHandles.find((uint64_t)(uintptr_t)DirectoryHandle);
        if (It == gDirHandles.end())
            return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
        DirLow = It->second.CanonicalDir;
    }

    std::vector<DirEntryPair> Entries;
    if (!DirLow.empty()) {
        BuildDirectoryEntries(DirLow, Entries);
    }

    ULONG StartIdx = RestartScan ? 0u : *HostCtx;
    if (RestartScan) *HostCtx = 0u;
    if (StartIdx >= Entries.size()) {
        if (HostRetLen) *HostRetLen = (ULONG)sizeof(UNICODE_STRING) * 2u;
        return (NTSTATUS)0x8000001AL; // STATUS_NO_MORE_ENTRIES
    }

    constexpr size_t kEntryHdrBytes = sizeof(UNICODE_STRING) * 2u; // 32 bytes on x64
    auto EntryStringBytes = [&](size_t Idx) -> size_t {
        return (Entries[Idx].Name.size() + 1u) * sizeof(wchar_t) +
               (Entries[Idx].TypeName.size() + 1u) * sizeof(wchar_t);
    };

    const size_t FirstNeeded = kEntryHdrBytes * 2u + EntryStringBytes(StartIdx);
    if (Length < FirstNeeded || !Buffer) {
        if (HostRetLen) *HostRetLen = (ULONG)FirstNeeded;
        return (NTSTATUS)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
    }

    auto* HostBuf = (uint8_t*)UcPtr(Buffer);
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    size_t MaxEntriesToPack = ReturnSingleEntry ? 1u : (Entries.size() - StartIdx);
    size_t PackedCount = 0;
    size_t TotalStrBytes = 0;
    for (size_t K = 0; K < MaxEntriesToPack; ++K) {
        size_t AddStr = EntryStringBytes(StartIdx + K);
        size_t Needed = (PackedCount + 2u) * kEntryHdrBytes + TotalStrBytes + AddStr;
        if (Needed > Length) break;
        TotalStrBytes += AddStr;
        PackedCount++;
    }
    if (PackedCount == 0) {
        if (HostRetLen) *HostRetLen = (ULONG)FirstNeeded;
        return (NTSTATUS)0xC0000023L;
    }

    const size_t TotalWritten = (PackedCount + 1u) * kEntryHdrBytes + TotalStrBytes;
    std::vector<uint8_t> Local(TotalWritten, 0);
    const uint64_t GuestBase = (uint64_t)Buffer;
    size_t StrOff = (PackedCount + 1u) * kEntryHdrBytes;

    for (size_t K = 0; K < PackedCount; ++K) {
        const auto& E = Entries[StartIdx + K];
        auto* Hdr = (UNICODE_STRING*)(Local.data() + K * kEntryHdrBytes);
        const USHORT NameBytes = (USHORT)(E.Name.size() * sizeof(wchar_t));
        const USHORT TypeBytes = (USHORT)(E.TypeName.size() * sizeof(wchar_t));

        Hdr[0].Length = NameBytes;
        Hdr[0].MaximumLength = (USHORT)(NameBytes + sizeof(wchar_t));
        Hdr[0].Buffer = (PWSTR)(GuestBase + StrOff);
        if (NameBytes > 0) memcpy(Local.data() + StrOff, E.Name.data(), NameBytes);
        StrOff += NameBytes + sizeof(wchar_t);

        Hdr[1].Length = TypeBytes;
        Hdr[1].MaximumLength = (USHORT)(TypeBytes + sizeof(wchar_t));
        Hdr[1].Buffer = (PWSTR)(GuestBase + StrOff);
        if (TypeBytes > 0) memcpy(Local.data() + StrOff, E.TypeName.data(), TypeBytes);
        StrOff += TypeBytes + sizeof(wchar_t);
    }

    if (HostBuf) {
        memcpy(HostBuf, Local.data(), TotalWritten);
    } else if (Uc) {
        uc_mem_write(Uc, GuestBase, Local.data(), TotalWritten);
    }

    *HostCtx = (ULONG)(StartIdx + PackedCount);
    if (HostRetLen) *HostRetLen = (ULONG)TotalWritten;

    const bool HasMore = (*HostCtx < Entries.size());
    if (!ReturnSingleEntry && HasMore) {
        return (NTSTATUS)0x00000105L; // STATUS_MORE_ENTRIES
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_NtOpenEvent(PHANDLE EventHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    return ObjectDirectoryManager::OpenNamedEvent(EventHandle, DesiredAccess, ObjectAttributes);
}

namespace {
std::string HexEncodeWide(const std::wstring& W) {
    static const char kH[] = "0123456789abcdef";
    std::string Out; Out.reserve(W.size() * 4);
    for (wchar_t Ch : W) {
        uint16_t U = (uint16_t)Ch;
        Out += { kH[(U >> 12) & 0xFu], kH[(U >> 8) & 0xFu], kH[(U >> 4) & 0xFu], kH[U & 0xFu] };
    }
    return Out.empty() ? std::string("-") : Out;
}
bool HexDecodeWide(const std::string& H, std::wstring& Out) {
    Out.clear();
    if (H == "-") return true;
    if ((H.size() % 4u) != 0) return false;
    auto N = [](char C) -> int { return (C >= '0' && C <= '9') ? C - '0' : (C >= 'a' && C <= 'f') ? 10 + C - 'a' : (C >= 'A' && C <= 'F') ? 10 + C - 'A' : -1; };
    for (size_t I = 0; I < H.size(); I += 4) {
        int A = N(H[I]), B = N(H[I + 1]), C = N(H[I + 2]), D = N(H[I + 3]);
        if ((A | B | C | D) < 0) return false;
        Out.push_back((wchar_t)((A << 12) | (B << 8) | (C << 4) | D));
    }
    return true;
}
} // namespace

void ObjectDirectoryManager::ExportSnapshotRows(std::ostream& Out, uint32_t& OutCount) {
    OutCount = 0;
    {
        std::lock_guard<std::mutex> G(gObjDirMu);
        for (const auto& [Low, Disp] : gCustomDirDisplay) { Out << "dir\t" << HexEncodeWide(Low) << "\t" << HexEncodeWide(Disp) << "\n"; OutCount++; }
        for (const auto& Drv : gRegisteredDrivers) { Out << "drv\t" << HexEncodeWide(Drv) << "\n"; OutCount++; }
    }
    std::lock_guard<std::mutex> G(gObjPathMu);
    for (const auto& [Uc, Pair] : gObjectPaths) { Out << "path\t0x" << std::hex << Uc << std::dec << "\t" << HexEncodeWide(Pair.NtPath) << "\t" << HexEncodeWide(Pair.DosPath) << "\n"; OutCount++; }
}

bool ObjectDirectoryManager::ImportSnapshotRows(std::istream& In, uint32_t ExpectedCount) {
    std::string Line;
    uint32_t Loaded = 0;
    while (std::getline(In, Line)) {
        if (!Line.empty() && Line.back() == '\r') Line.pop_back();
        if (Line.empty() || Line[0] == '#') continue;
        size_t T1 = Line.find('\t'); if (T1 == std::string::npos) return false;
        std::string Kind = Line.substr(0, T1);
        if (Kind == "dir") {
            size_t T2 = Line.find('\t', T1 + 1); std::wstring Low, Disp;
            if (T2 == std::string::npos || !HexDecodeWide(Line.substr(T1 + 1, T2 - T1 - 1), Low) || !HexDecodeWide(Line.substr(T2 + 1), Disp)) return false;
            std::lock_guard<std::mutex> G(gObjDirMu); gCustomDirsLower.insert(Low); gCustomDirDisplay[Low] = Disp;
        } else if (Kind == "drv") {
            std::wstring Drv; if (!HexDecodeWide(Line.substr(T1 + 1), Drv)) return false;
            std::lock_guard<std::mutex> G(gObjDirMu); gRegisteredDrivers.insert(Drv);
        } else if (Kind == "path") {
            size_t T2 = Line.find('\t', T1 + 1), T3 = (T2 == std::string::npos) ? std::string::npos : Line.find('\t', T2 + 1);
            std::wstring NtP, DosP;
            if (T2 == std::string::npos || T3 == std::string::npos || !HexDecodeWide(Line.substr(T2 + 1, T3 - T2 - 1), NtP) || !HexDecodeWide(Line.substr(T3 + 1), DosP)) return false;
            std::lock_guard<std::mutex> G(gObjPathMu); gObjectPaths[_strtoui64(Line.substr(T1 + 1, T2 - T1 - 1).c_str(), nullptr, 16)] = { NtP, DosP };
        } else { return false; }
        Loaded++;
    }
    return Loaded == ExpectedCount;
}
