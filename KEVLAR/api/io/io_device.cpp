#include "include/common.h"
#include "io_device.h"
#include "core/registry/virtual_fs.h"
#include "core/process/unicorn_threading.h"
#include "core/io/io_manager.h"
#include "api/ke/ke_event.h"
#include "api/ob/ob_directory.h"
#include "api/ps/ps_process.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <atomic>
#include <cwctype>
#include <thread>

NTSTATUS h_ZwClose(HANDLE Handle);

static std::mutex gSymLinkHandleMu;
static std::unordered_map<uint64_t, std::wstring> gSymLinkHandles;
static std::unordered_map<std::wstring, std::wstring> gExtraSymLinks;
static uint64_t gNextSymLinkHandle = 0x51A00001ULL;

static std::wstring NormalizeSymLinkKey(const std::wstring& Raw) {
    std::wstring Out = Raw;
    while (Out.size() > 1 && (Out.back() == L'\\' || Out.back() == L'/')) Out.pop_back();
    if (_wcsnicmp(Out.c_str(), L"\\DosDevices\\", 12) == 0) Out = L"\\??\\" + Out.substr(12);
    else if (_wcsnicmp(Out.c_str(), L"\\GLOBAL??\\", 10) == 0) Out = L"\\??\\" + Out.substr(10);
    else if (_wcsnicmp(Out.c_str(), L"\\\\.\\", 4) == 0) Out = L"\\??\\" + Out.substr(4);
    for (wchar_t& C : Out) C = (wchar_t)towlower(C);
    return Out;
}

namespace DeviceTracker {
    std::vector<DeviceInfo> Devices;
    std::mutex DeviceLock;

    namespace {
        struct GuestDeviceHandleEntry {
            uint64_t DevUc = 0;
            uint64_t FileObjUc = 0;
            ACCESS_MASK GrantedAccess = 0xC0100080u;
        };
        std::mutex GuestDevHandleMu;
        std::unordered_map<uint64_t, GuestDeviceHandleEntry> GuestDevHandles;
        uint64_t NextGuestDevHandle = 0xDE700001ULL;

        std::wstring NormalizeDevLookupPath(const std::wstring& Raw) {
            std::wstring Out = Raw;
            while (Out.size() > 1 && (Out.back() == L'\\' || Out.back() == L'/')) {
                Out.pop_back();
            }
            if (_wcsnicmp(Out.c_str(), L"\\DosDevices\\", 12) == 0) {
                Out = L"\\??\\" + Out.substr(12);
            } else if (_wcsnicmp(Out.c_str(), L"\\\\.\\", 4) == 0) {
                Out = L"\\??\\" + Out.substr(4);
            }
            for (wchar_t& C : Out) C = (wchar_t)towlower(C);
            return Out;
        }

        bool IsDispatchRoutineRegistered(uint64_t DevUc, UCHAR MajorIdx, bool& OutIsSentinel) {
            OutIsSentinel = false;
            uint64_t TopDevUc = (uint64_t)h_IoGetAttachedDevice((_DEVICE_OBJECT*)DevUc);
            if (!TopDevUc) TopDevUc = DevUc;
            auto* DevHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(TopDevUc);
            uint64_t DrvUc = (DevHost && DevHost->DriverObject) ? (uint64_t)DevHost->DriverObject : DRIVER_OBJ_BASE_UC;
            auto* DrvHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvUc);
            if (!DrvHost || MajorIdx >= 28) return false;
            uint64_t Fn = (uint64_t)DrvHost->MajorFunction[MajorIdx];
            if (!Fn) return false;
            std::shared_lock<std::shared_mutex> SGuard(UnicornEmu::EngineLock);
            OutIsSentinel = (UnicornEmu::SentinelMap.find(Fn) != UnicornEmu::SentinelMap.end());
            return true;
        }
    }

    uint64_t FindByName(const std::wstring& Name) {
        if (Name.empty()) return 0;
        if (uint64_t IfcDevUc = IoResolveEnabledDeviceInterfaceTarget(Name, nullptr))
            return IfcDevUc;
        std::wstring Target = NormalizeDevLookupPath(Name);
        if (Target.empty()) return 0;
        std::wstring ExtraTarget;
        {
            std::lock_guard<std::mutex> SymGuard(gSymLinkHandleMu);
            auto SIt = gExtraSymLinks.find(NormalizeSymLinkKey(Name));
            if (SIt != gExtraSymLinks.end() && !SIt->second.empty()) {
                ExtraTarget = NormalizeDevLookupPath(SIt->second);
            }
        }
        std::lock_guard<std::mutex> Guard(DeviceLock);
        for (auto& Dev : Devices) {
            if ((!Dev.DeviceName.empty() && NormalizeDevLookupPath(Dev.DeviceName) == Target) ||
                (!Dev.SymLinkName.empty() && NormalizeDevLookupPath(Dev.SymLinkName) == Target) ||
                (!ExtraTarget.empty() && !Dev.DeviceName.empty() && NormalizeDevLookupPath(Dev.DeviceName) == ExtraTarget)) {
                return Dev.UcAddr;
            }
        }
        return 0;
    }

    uint64_t FindOrCreateSystemDeviceByName(const std::wstring& Name) {
        if (Name.empty()) return 0;
        if (uint64_t Existing = FindByName(Name))
            return Existing;

        std::wstring EffectiveName = Name;
        {
            std::lock_guard<std::mutex> SymGuard(gSymLinkHandleMu);
            auto SIt = gExtraSymLinks.find(NormalizeSymLinkKey(Name));
            if (SIt != gExtraSymLinks.end() && !SIt->second.empty()) {
                EffectiveName = SIt->second;
            }
        }
        if (uint64_t Existing = FindByName(EffectiveName))
            return Existing;

        static const wchar_t* const kStdDevs[] = {
            L"\\Device\\Tcp", L"\\Device\\Udp", L"\\Device\\Ip", L"\\Device\\Ip6",
            L"\\Device\\RawIp", L"\\Device\\Afd", L"\\Device\\Nsi", L"\\Device\\Null",
            L"\\Device\\Beep", L"\\Device\\KsecDD", L"\\Device\\MountPointManager",
            L"\\Device\\PhysicalMemory", L"\\DosDevices\\MountPointManager",
            L"\\??\\MountPointManager", L"\\??\\NUL"
        };
        const wchar_t* CanonicalDevName = nullptr;
        for (const wchar_t* Cand : kStdDevs) {
            if (_wcsicmp(EffectiveName.c_str(), Cand) == 0) {
                CanonicalDevName = Cand;
                break;
            }
        }
        if (!CanonicalDevName)
            return 0;

        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        if (!Uc) return 0;

        std::lock_guard<std::mutex> Guard(DeviceLock);
        std::wstring NormCand = NormalizeDevLookupPath(CanonicalDevName);
        for (const auto& Dev : Devices) {
            if (!Dev.DeviceName.empty() && NormalizeDevLookupPath(Dev.DeviceName) == NormCand)
                return Dev.UcAddr;
        }

        uint64_t DevUc = UnicornMem::AllocateVariable(Uc, sizeof(_DEVICE_OBJECT) + 0x50u, "SyntheticSysDevice");
        if (!DevUc) return 0;
        if (auto* DevHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevUc)) {
            memset(DevHost, 0, sizeof(_DEVICE_OBJECT) + 0x50u);
            DevHost->Type = 3;
            DevHost->Size = sizeof(_DEVICE_OBJECT);
            DevHost->ReferenceCount = 1;
            DevHost->StackSize = 1;
            DevHost->DeviceType = 0x22; // FILE_DEVICE_UNKNOWN
            h_KeInitializeDeviceQueue((PVOID)(DevUc + offsetof(_DEVICE_OBJECT, DeviceQueue)));
            IoInitDevObjExtension(DevUc, DevHost, DevUc + sizeof(_DEVICE_OBJECT), (uint8_t*)DevHost + sizeof(_DEVICE_OBJECT));
        }
        Devices.push_back(DeviceInfo{ DevUc, CanonicalDevName, L"", 0x22u });
        ObjectDirectoryManager::RegisterNamedObjectPath(DevUc, CanonicalDevName);
        return DevUc;
    }

    NTSTATUS OpenGuestDeviceHandle(const wchar_t* PathStr, HANDLE& OutHandle, ACCESS_MASK DesiredAccess, ULONG CreateOptions) {
        OutHandle = nullptr;
        if (!PathStr || !PathStr[0])
            return (NTSTATUS)0xC0000034L;
        uint64_t DevUc = FindByName(PathStr);
        if (!DevUc)
            return (NTSTATUS)0xC0000034L;

        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        uint64_t FileObjUc = IoManager::AllocateFileObject(Uc, DevUc);
        if (!FileObjUc)
            return (NTSTATUS)0xC000009AL;

        const bool HasRead =
            (DesiredAccess & (GENERIC_READ | GENERIC_ALL | FILE_READ_DATA | MAXIMUM_ALLOWED)) != 0;
        const bool HasWrite =
            (DesiredAccess & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | MAXIMUM_ALLOWED)) != 0;
        const bool HasDelete =
            (DesiredAccess & (GENERIC_ALL | DELETE | MAXIMUM_ALLOWED)) != 0;
        ACCESS_MASK Granted = DesiredAccess;
        if (HasRead) Granted |= FILE_READ_DATA;
        if (HasWrite) Granted |= FILE_WRITE_DATA;
        if (auto* FoHost = (_FILE_OBJECT*)UnicornMem::UcToHost(FileObjUc)) {
            FoHost->ReadAccess = HasRead ? 1 : 0;
            FoHost->WriteAccess = HasWrite ? 1 : 0;
            FoHost->DeleteAccess = HasDelete ? 1 : 0;
            if ((CreateOptions & 0x00000010u /*FILE_SYNCHRONOUS_IO_ALERT*/) != 0) {
                FoHost->Flags |= 0x00000002u /*FO_SYNCHRONOUS_IO*/ | 0x00000004u /*FO_ALERTABLE_IO*/;
            } else if ((CreateOptions & 0x00000020u /*FILE_SYNCHRONOUS_IO_NONALERT*/) != 0) {
                FoHost->Flags |= 0x00000002u /*FO_SYNCHRONOUS_IO*/;
            }
        }

        bool IsSentinel = false;
        if (IsDispatchRoutineRegistered(DevUc, 0x00 /*IRP_MJ_CREATE*/, IsSentinel) && !IsSentinel) {
            auto Res = IoManager::DispatchCreate(DevUc, FileObjUc);
            if (Res.Status < 0) {
                IoManager::FreeFileObject(FileObjUc);
                return Res.Status;
            }
        }

        uint64_t NewH = 0;
        {
            std::lock_guard<std::mutex> Guard(GuestDevHandleMu);
            NewH = NextGuestDevHandle++;
            GuestDevHandles[NewH] = GuestDeviceHandleEntry{ DevUc, FileObjUc, Granted };
        }
        OutHandle = (HANDLE)NewH;
        Logger::Log("{GRN}\tOpened guest device %ls -> handle=%p (dev=0x%llx fileObj=0x%llx access=0x%08x){RESET}\n",
            PathStr, OutHandle, DevUc, FileObjUc, (uint32_t)Granted);
        return 0;
    }

    bool IsGuestDeviceHandle(HANDLE Handle) {
        std::lock_guard<std::mutex> Guard(GuestDevHandleMu);
        return GuestDevHandles.count((uint64_t)(uintptr_t)Handle) != 0;
    }

    bool LookupGuestDeviceHandle(HANDLE Handle, uint64_t& OutDevUc, uint64_t& OutFileObjUc, ACCESS_MASK* OutGrantedAccess) {
        std::lock_guard<std::mutex> Guard(GuestDevHandleMu);
        auto It = GuestDevHandles.find((uint64_t)(uintptr_t)Handle);
        if (It == GuestDevHandles.end()) {
            OutDevUc = 0;
            OutFileObjUc = 0;
            if (OutGrantedAccess) *OutGrantedAccess = 0;
            return false;
        }
        OutDevUc = It->second.DevUc;
        OutFileObjUc = It->second.FileObjUc;
        if (OutGrantedAccess) *OutGrantedAccess = It->second.GrantedAccess;
        return true;
    }

    NTSTATUS CloseGuestDeviceHandle(HANDLE Handle) {
        GuestDeviceHandleEntry Ent = {};
        {
            std::lock_guard<std::mutex> Guard(GuestDevHandleMu);
            auto It = GuestDevHandles.find((uint64_t)(uintptr_t)Handle);
            if (It == GuestDevHandles.end())
                return (NTSTATUS)0xC0000008L;
            Ent = It->second;
            GuestDevHandles.erase(It);
        }
        IoManager::CancelPendingAsyncIrpsForFileObject(Ent.FileObjUc, 0, 0, nullptr);
        bool IsSentinel = false;
        if (IsDispatchRoutineRegistered(Ent.DevUc, 0x12 /*IRP_MJ_CLEANUP*/, IsSentinel) && !IsSentinel) {
            IoManager::DispatchCleanup(Ent.DevUc, Ent.FileObjUc);
        }
        if (IsDispatchRoutineRegistered(Ent.DevUc, 0x02 /*IRP_MJ_CLOSE*/, IsSentinel) && !IsSentinel) {
            IoManager::DispatchClose(Ent.DevUc, Ent.FileObjUc);
        }
        IoManager::FreeFileObject(Ent.FileObjUc);
        return 0;
    }

    uint64_t GetFirst() {
        std::lock_guard<std::mutex> Guard(DeviceLock);
        if (!Devices.empty())
            return Devices[0].UcAddr;
        return 0;
    }

    const DeviceInfo* GetByIndex(size_t Index) {
        std::lock_guard<std::mutex> Guard(DeviceLock);
        if (Index < Devices.size())
            return &Devices[Index];
        return nullptr;
    }

    size_t GetCount() {
        std::lock_guard<std::mutex> Guard(DeviceLock);
        return Devices.size();
    }
}

NTSTATUS h_IoCreateDevice(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType,
    ULONG DeviceCharacteristics, BOOLEAN Exclusive, _DEVICE_OBJECT** DeviceObject) {
    (void)Exclusive;
    const size_t AlignedExtSize = ((size_t)DeviceExtensionSize + 0xFULL) & ~0xFULL;
    const size_t DevObjExtBytes = 0x50u;
    uint64_t DevUcAddr = UnicornMem::AllocateVariable(
        UnicornThread::GetCurrentEngine(),
        sizeof(_DEVICE_OBJECT) + AlignedExtSize + DevObjExtBytes,
        "CreatedDeviceObject");
    auto RealDevice = DevUcAddr ? (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevUcAddr) : nullptr;
    if (!DevUcAddr || !RealDevice)
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES

    memset(RealDevice, 0, sizeof(_DEVICE_OBJECT) + AlignedExtSize + DevObjExtBytes);

    RealDevice->DeviceType = DeviceType;
    RealDevice->Characteristics = DeviceCharacteristics;
    RealDevice->Type = 3;
    RealDevice->Size = (USHORT)(sizeof(_DEVICE_OBJECT) + DeviceExtensionSize);
    RealDevice->ReferenceCount = 1;
    RealDevice->DriverObject = DriverObject;
    RealDevice->NextDevice = 0;
    RealDevice->StackSize = 1;
    if (auto* HostDrv = (_DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)DriverObject)) {
        RealDevice->NextDevice = HostDrv->DeviceObject;
        HostDrv->DeviceObject = (_DEVICE_OBJECT*)DevUcAddr;
    }

    if (DeviceExtensionSize) {
        RealDevice->DeviceExtension = (PVOID)(DevUcAddr + sizeof(_DEVICE_OBJECT));
    }
    h_KeInitializeDeviceQueue((PVOID)(DevUcAddr + offsetof(_DEVICE_OBJECT, DeviceQueue)));
    IoInitDevObjExtension(
        DevUcAddr,
        RealDevice,
        DevUcAddr + sizeof(_DEVICE_OBJECT) + AlignedExtSize,
        (uint8_t*)RealDevice + sizeof(_DEVICE_OBJECT) + AlignedExtSize);

    auto HostDevObj = (_DEVICE_OBJECT**)UnicornMem::UcToHost((uint64_t)DeviceObject);
    if (HostDevObj) {
        *HostDevObj = (_DEVICE_OBJECT*)DevUcAddr;
    } else {
        uc_mem_write(UnicornThread::GetCurrentEngine(), (uint64_t)DeviceObject, &DevUcAddr, sizeof(DevUcAddr));
    }

    auto HostDevName = DeviceName ? UcPtr(DeviceName) : nullptr;
    std::wstring DevNameStr;
    if (HostDevName && HostDevName->Buffer) {
        auto HostBuf = UcPtr(HostDevName->Buffer);
        if (HostBuf)
            DevNameStr = std::wstring(HostBuf, HostDevName->Length / sizeof(wchar_t));
    }

    Logger::Log("  {GRN}Created device: {WHT}%ls {GRN}-> {WHT}0x%llx{RESET}\n",
        DevNameStr.empty() ? L"(null)" : DevNameStr.c_str(), DevUcAddr);

    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        DeviceTracker::Devices.push_back({ DevUcAddr, DevNameStr, L"", DeviceType });
    }
    if (!DevNameStr.empty()) {
        ObjectDirectoryManager::RegisterNamedObjectPath(DevUcAddr, DevNameStr);
    }
    KevlarTelemetry::RecordDevice(DevUcAddr, DevNameStr, DeviceType);
    UnicornEmu::RegisterKstructWatch(
        UnicornThread::GetCurrentEngine(),
        DevUcAddr,
        sizeof(_DEVICE_OBJECT) + AlignedExtSize,
        "Device." + (DevNameStr.empty() ? std::string("Unnamed") : KevlarTelemetry::WideToUtf8(DevNameStr)));

    return 0;
}

NTSTATUS h_IoCreateFileEx(PHANDLE FileHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, void* IoStatusBlock,
    PLARGE_INTEGER AllocationSize, ULONG FileAttributes, ULONG ShareAccess, ULONG Disposition, ULONG CreateOptions, PVOID EaBuffer, ULONG EaLength,
    void* CreateFileType, PVOID InternalParameters, ULONG Options, void* DriverContext) {

    auto HostHandle = UcPtr(FileHandle);
    auto HostIsb = UcPtr(IoStatusBlock);
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);

    std::wstring RootedPath;
    NTSTATUS RootSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, RootedPath, nullptr);
    if (RootSt < 0) return RootSt;
    if (!RootedPath.empty()) {
        LocalName.Buffer = (PWSTR)RootedPath.c_str();
        LocalName.Length = (USHORT)(RootedPath.size() * sizeof(wchar_t));
        LocalName.MaximumLength = (USHORT)(LocalName.Length + sizeof(wchar_t));
        LocalOa.ObjectName = &LocalName;
    }

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;
    Logger::Log("  {YEL}IoCreateFileEx: {WHT}%ls{RESET}\n", PathStr ? PathStr : L"(null)");

    if (DesiredAccess == 0xC0000000)
        DesiredAccess = 0xC0100080;

    if (PathStr && DeviceTracker::FindByName(PathStr) != 0) {
        HANDLE DevH = nullptr;
        NTSTATUS DevSt = DeviceTracker::OpenGuestDeviceHandle(PathStr, DevH, DesiredAccess, CreateOptions);
        if (DevSt >= 0 && HostHandle) *HostHandle = DevH;
        if (HostIsb) {
            auto* Isb = (_IO_STATUS_BLOCK*)HostIsb;
            Isb->Status = DevSt;
            Isb->Information = (DevSt >= 0) ? 1 : 0;
        }
        return DevSt;
    }

    bool VfsRejected = false;
    std::wstring LocalPath = PathStr ? VirtualFs::NtPathToLocalW(PathStr, &VfsRejected) : L"";
    if (VfsRejected) {
        return (NTSTATUS)0xC0000039L; // STATUS_OBJECT_PATH_INVALID
    }

    if (!LocalPath.empty()) {
        bool IsCreate = (Disposition == 0 || Disposition == 2 || Disposition == 3 || Disposition == 5);
        bool WantsWrite = (DesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE)) != 0;
        bool Exists = VirtualFs::LocalExists(LocalPath);

        if (IsCreate || Exists) {
            HANDLE H = VirtualFs::CreateLocalFile(LocalPath, DesiredAccess, FileAttributes, ShareAccess, Disposition, CreateOptions);
            if (H != INVALID_HANDLE_VALUE) {
                HandleManager::RegisterOwnedHostHandle(H);
                if (HostHandle) *HostHandle = H;
                if (HostIsb) {
                    auto Isb = (_IO_STATUS_BLOCK*)HostIsb;
                    Isb->Status = 0;
                    Isb->Information = Exists ? 1 : 2;
                }
                Logger::Log("  {GRN}VFS: IoCreateFileEx -> {WHT}%ls {GRN}handle={WHT}%p{RESET}\n", LocalPath.c_str(), H);
                return 0;
            }
            DWORD Err = GetLastError();
            if (Err == ERROR_FILE_EXISTS || Err == ERROR_ALREADY_EXISTS)
                return (NTSTATUS)0xC0000035;
            if (Err == ERROR_PATH_NOT_FOUND)
                return (NTSTATUS)0xC000003A;
            if (Err == ERROR_ACCESS_DENIED)
                return (NTSTATUS)0xC0000022;
            return (NTSTATUS)0xC0000034;
        }
        if (WantsWrite || Disposition == 4) {
            return (NTSTATUS)0xC0000034;
        }
    }

    if ((DesiredAccess & (GENERIC_WRITE | FILE_WRITE_DATA | FILE_APPEND_DATA | DELETE | WRITE_DAC | WRITE_OWNER)) != 0 ||
        Disposition != 1 || (CreateOptions & 0x00001000) != 0) {
        return (NTSTATUS)0xC0000034;
    }

    std::wstring RewrittenStorage;
    UNICODE_STRING RewrittenName = {};
    RewriteSystemRootPath(LocalOa, RewrittenName, RewrittenStorage);
    LARGE_INTEGER LocalAllocSize = {};
    PLARGE_INTEGER HostAllocSize = nullptr;
    if (AllocationSize && UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)AllocationSize, &LocalAllocSize, sizeof(LocalAllocSize))) {
        HostAllocSize = &LocalAllocSize;
    }
    (void)EaBuffer; (void)EaLength;
    ULONG SafeOptions = CreateOptions & ~(0x00010000);
    ACCESS_MASK SafeAccess = DesiredAccess;
    if (SafeOptions & (0x10 | 0x20))
        SafeAccess |= SYNCHRONIZE;
    auto Ret = __NtRoutine("NtCreateFile", HostHandle, SafeAccess, &LocalOa, HostIsb, HostAllocSize, FileAttributes, ShareAccess,
        Disposition, SafeOptions, (PVOID)nullptr, (ULONG)0);
    if (Ret >= 0 && HostHandle && *HostHandle) {
        HandleManager::RegisterOwnedHostHandle(*HostHandle);
    }
    Logger::Log("  {GRY}IoCreateFileEx OS return: {WHT}%08x{RESET}\n", Ret);
    return Ret;
}

NTSTATUS h_IoDeleteSymbolicLink(PUNICODE_STRING SymbolicLinkName) {
    auto HostSymName = SymbolicLinkName ? UcPtr(SymbolicLinkName) : nullptr;
    if (!HostSymName || !HostSymName->Buffer) return STATUS_INVALID_PARAMETER;
    PWSTR HostBuf = UcPtr(HostSymName->Buffer);
    if (!HostBuf) return STATUS_INVALID_PARAMETER;
    std::wstring SymStr(HostBuf, HostSymName->Length / sizeof(wchar_t));
    Logger::Log("{CYN}\tIoDeleteSymbolicLink: %ls{RESET}\n", SymStr.c_str());
    std::wstring Key = NormalizeSymLinkKey(SymStr);
    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        for (auto& Dev : DeviceTracker::Devices) {
            if (!Dev.SymLinkName.empty() && NormalizeSymLinkKey(Dev.SymLinkName) == Key)
                Dev.SymLinkName.clear();
        }
    }
    {
        std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
        gExtraSymLinks.erase(Key);
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoCreateSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName) {
    auto HostSym = SymbolicLinkName ? UcPtr(SymbolicLinkName) : nullptr;
    auto HostDev = DeviceName ? UcPtr(DeviceName) : nullptr;
    if (!HostSym || !HostDev || !HostSym->Buffer || !HostDev->Buffer) return STATUS_INVALID_PARAMETER;
    auto HostSymBuf = UcPtr(HostSym->Buffer);
    auto HostDevBuf = UcPtr(HostDev->Buffer);
    if (!HostSymBuf || !HostDevBuf) return STATUS_INVALID_PARAMETER;
    std::wstring SymStr(HostSymBuf, HostSym->Length / sizeof(wchar_t));
    std::wstring DevStr(HostDevBuf, HostDev->Length / sizeof(wchar_t));
    Logger::Log("{CYN}\tIoCreateSymbolicLink: %ls -> %ls{RESET}\n", SymStr.c_str(), DevStr.c_str());

    bool LinkedToDev = false;
    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        for (auto& Dev : DeviceTracker::Devices) {
            if (!Dev.DeviceName.empty() && _wcsicmp(Dev.DeviceName.c_str(), DevStr.c_str()) == 0) {
                Dev.SymLinkName = SymStr;
                LinkedToDev = true;
                break;
            }
        }
    }
    if (!LinkedToDev) {
        std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
        gExtraSymLinks[NormalizeSymLinkKey(SymStr)] = DevStr;
    }
    if (KevlarGlobal::OnSymlinkSnapshotFn) KevlarGlobal::OnSymlinkSnapshotFn();
    return STATUS_SUCCESS;
}

bool IsSyntheticSymbolicLinkHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
    return gSymLinkHandles.count((uint64_t)(uintptr_t)Handle) != 0;
}

void FreeSyntheticSymbolicLinkHandle(HANDLE Handle) {
    std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
    gSymLinkHandles.erase((uint64_t)(uintptr_t)Handle);
}

NTSTATUS h_ZwOpenSymbolicLinkObject(PHANDLE LinkHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes) {
    (void)DesiredAccess;
    auto* HostHandle = LinkHandle ? UcPtr(LinkHandle) : nullptr;
    if (!HostHandle || !ObjectAttributes) return STATUS_INVALID_PARAMETER;
    std::wstring NameStr;
    NTSTATUS PathSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, NameStr, nullptr);
    if (PathSt < 0) return PathSt;
    if (NameStr.empty()) return (NTSTATUS)0xC0000033L; // STATUS_OBJECT_NAME_INVALID

    std::wstring Key = NormalizeSymLinkKey(NameStr);
    std::wstring ResolvedTarget;
    bool Matched = false;
    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        for (const auto& Dev : DeviceTracker::Devices) {
            if (!Dev.SymLinkName.empty() && NormalizeSymLinkKey(Dev.SymLinkName) == Key) {
                ResolvedTarget = Dev.DeviceName;
                Matched = true;
                break;
            }
        }
    }
    if (!Matched) {
        std::wstring IfcDevTarget;
        if (IoResolveEnabledDeviceInterfaceTarget(NameStr, &IfcDevTarget) != 0 && !IfcDevTarget.empty()) {
            ResolvedTarget = IfcDevTarget;
            Matched = true;
        }
    }
    if (!Matched) {
        std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
        auto It = gExtraSymLinks.find(Key);
        if (It != gExtraSymLinks.end()) {
            ResolvedTarget = It->second;
            Matched = true;
        }
    }
    if (!Matched) {
        if (_wcsicmp(NameStr.c_str(), L"\\SystemRoot") == 0) {
            ResolvedTarget = L"\\Device\\HarddiskVolume3\\Windows"; Matched = true;
        } else if (_wcsicmp(NameStr.c_str(), L"\\DosDevices") == 0) {
            ResolvedTarget = L"\\??"; Matched = true;
        } else if (Key == L"\\??\\c:") {
            ResolvedTarget = L"\\Device\\HarddiskVolume3"; Matched = true;
        } else if (Key == L"\\??\\physicaldrive0") {
            ResolvedTarget = L"\\Device\\Harddisk0\\DR0"; Matched = true;
        } else if (Key == L"\\??\\harddiskvolume1") {
            ResolvedTarget = L"\\Device\\HarddiskVolume1"; Matched = true;
        } else if (Key == L"\\??\\harddiskvolume2") {
            ResolvedTarget = L"\\Device\\HarddiskVolume2"; Matched = true;
        } else if (Key == L"\\??\\harddiskvolume3") {
            ResolvedTarget = L"\\Device\\HarddiskVolume3"; Matched = true;
        } else if (Key == L"\\??\\nul") {
            ResolvedTarget = L"\\Device\\Null"; Matched = true;
        } else if (Key == L"\\??\\globalroot") {
            ResolvedTarget = L""; Matched = true;
        } else if (_wcsicmp(NameStr.c_str(), L"\\KnownDlls\\KnownDllPath") == 0) {
            ResolvedTarget = L"C:\\Windows\\System32"; Matched = true;
        } else if (_wcsicmp(NameStr.c_str(), L"\\KnownDlls32\\KnownDllPath") == 0) {
            ResolvedTarget = L"C:\\Windows\\SysWOW64"; Matched = true;
        }
    }

    if (Matched) {
        std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
        uint64_t H = gNextSymLinkHandle++;
        gSymLinkHandles[H] = ResolvedTarget;
        *HostHandle = (HANDLE)H;
        Logger::Log("{GRN}\tZwOpenSymbolicLinkObject: %ls -> %ls (handle=0x%llx){RESET}\n",
            NameStr.c_str(), ResolvedTarget.c_str(), H);
        return STATUS_SUCCESS;
    }

    *HostHandle = nullptr;
    Logger::Log("{YEL}\tZwOpenSymbolicLinkObject: hermetic miss %ls -> STATUS_OBJECT_NAME_NOT_FOUND{RESET}\n", NameStr.c_str());
    return (NTSTATUS)0xC0000034L;
}

NTSTATUS h_ZwQuerySymbolicLinkObject(HANDLE LinkHandle, PUNICODE_STRING LinkTarget, PULONG ReturnedLength) {
    auto* HostTarget = LinkTarget ? UcPtr(LinkTarget) : nullptr;
    auto* HostRetLen = ReturnedLength ? UcPtr(ReturnedLength) : nullptr;
    if (!HostTarget) return STATUS_INVALID_PARAMETER;

    std::wstring SynthTarget;
    {
        std::lock_guard<std::mutex> Guard(gSymLinkHandleMu);
        auto It = gSymLinkHandles.find((uint64_t)(uintptr_t)LinkHandle);
        if (It == gSymLinkHandles.end()) return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
        SynthTarget = It->second;
    }

    ULONG ByteLen = (ULONG)(SynthTarget.size() * sizeof(wchar_t));
    ULONG ReqBytes = ByteLen + sizeof(wchar_t);
    if (HostRetLen) *HostRetLen = ReqBytes;
    if (HostTarget->MaximumLength < ByteLen) return (NTSTATUS)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
    auto* DstBuf = HostTarget->Buffer ? UcPtr(HostTarget->Buffer) : nullptr;
    if (!DstBuf && ByteLen > 0) return STATUS_INVALID_PARAMETER;
    if (DstBuf && ByteLen > 0) memcpy(DstBuf, SynthTarget.data(), ByteLen);
    if (DstBuf && HostTarget->MaximumLength >= ReqBytes) DstBuf[SynthTarget.size()] = L'\0';
    HostTarget->Length = (USHORT)ByteLen;
    return STATUS_SUCCESS;
}

BOOL h_IoIsSystemThread(_ETHREAD* thread) {
    auto HostThread = thread ? UcPtr(thread) : nullptr;
    if (!HostThread) return FALSE;
    return (HostThread->Tcb.MiscFlags & 0x400) != 0;
}

void h_IoDeleteDevice(_DEVICE_OBJECT* obj) {
    if (!obj) return;
    uint64_t TargetUc = (uint64_t)obj;
    IoCleanupDeviceInterfacesForDevice(TargetUc);
    IoDetachOnDeviceDelete(TargetUc);
    if (auto* HostDev = (_DEVICE_OBJECT*)UnicornMem::UcToHost(TargetUc)) {
        if (auto* HostDrv = (_DRIVER_OBJECT*)UnicornMem::UcToHost((uint64_t)HostDev->DriverObject)) {
            if ((uint64_t)HostDrv->DeviceObject == TargetUc) {
                HostDrv->DeviceObject = HostDev->NextDevice;
            } else {
                uint64_t CurUc = (uint64_t)HostDrv->DeviceObject;
                for (int Guard = 0; CurUc && Guard < 64; ++Guard) {
                    auto* CurHost = (_DEVICE_OBJECT*)UnicornMem::UcToHost(CurUc);
                    if (!CurHost) break;
                    if ((uint64_t)CurHost->NextDevice == TargetUc) {
                        CurHost->NextDevice = HostDev->NextDevice;
                        break;
                    }
                    CurUc = (uint64_t)CurHost->NextDevice;
                }
            }
        }
        HostDev->NextDevice = nullptr;
    }
    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        for (auto It = DeviceTracker::Devices.begin(); It != DeviceTracker::Devices.end(); ++It) {
            if (It->UcAddr == TargetUc) {
                DeviceTracker::Devices.erase(It);
                break;
            }
        }
    }
    UnicornEmu::UnregisterKstructWatch(TargetUc);
    if (UnicornMem::IsTracked(TargetUc)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, TargetUc);
    }
    Logger::Log("{CYN}\tIoDeleteDevice: 0x%llx{RESET}\n", TargetUc);
}

static thread_local void* gTopLevelIrpUc = nullptr;

void* h_IoGetTopLevelIrp() {
    return gTopLevelIrpUc;
}

void h_IoSetTopLevelIrp(void* Irp) {
    gTopLevelIrpUc = Irp;
}

static std::wstring NtFilePathToDosPath(const std::wstring& Raw) {
    if (Raw.empty()) return {};
    if (Raw.size() >= 2 && Raw[1] == L':') return Raw;
    if (_wcsnicmp(Raw.c_str(), L"\\??\\", 4) == 0 && Raw.size() >= 6 && Raw[5] == L':') return Raw.substr(4);
    if (_wcsnicmp(Raw.c_str(), L"\\DosDevices\\", 12) == 0 && Raw.size() >= 14 && Raw[13] == L':') return Raw.substr(12);
    if (_wcsnicmp(Raw.c_str(), L"\\Device\\HarddiskVolume3\\", 24) == 0) return L"C:\\" + Raw.substr(24);
    if (_wcsicmp(Raw.c_str(), L"\\Device\\HarddiskVolume3") == 0) return L"C:\\";
    if (_wcsnicmp(Raw.c_str(), L"\\SystemRoot\\", 12) == 0) return L"C:\\Windows\\" + Raw.substr(12);
    if (Raw[0] == L'\\') return L"C:" + Raw;
    return L"C:\\" + Raw;
}

NTSTATUS h_IoQueryFileDosDeviceName(PVOID fileObject, PVOID* name_info) {
    if (!fileObject || !name_info) return STATUS_INVALID_PARAMETER;
    auto HostNameInfo = (PVOID*)UcPtr(name_info);
    if (!HostNameInfo) return STATUS_INVALID_PARAMETER;

    std::wstring NtPath, DosPath;
    if (ObjectDirectoryManager::LookupNamedObjectPath((uint64_t)fileObject, NtPath, DosPath)) {
        if (DosPath.empty()) DosPath = NtFilePathToDosPath(NtPath);
    }
    if (DosPath.empty()) {
        if (const auto* HostFo = (const _FILE_OBJECT*)UnicornMem::UcToHost((uint64_t)fileObject)) {
            if (HostFo->FileName.Buffer && HostFo->FileName.Length >= sizeof(wchar_t)) {
                if (const auto* FnBuf = (const wchar_t*)UnicornMem::UcToHost((uint64_t)HostFo->FileName.Buffer)) {
                    std::wstring Rel(FnBuf, HostFo->FileName.Length / sizeof(wchar_t));
                    DosPath = NtFilePathToDosPath(Rel);
                }
            }
        }
    }
    if (DosPath.empty()) DosPath = L"C:\\Windows\\System32\\ntoskrnl.exe";

    USHORT ByteLen = (USHORT)(DosPath.size() * sizeof(wchar_t));
    size_t AllocBytes = sizeof(UNICODE_STRING) + (size_t)ByteLen + sizeof(wchar_t) + 16u;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t BufUc = UnicornMem::AllocatePool(Uc, AllocBytes);
    auto* HostBuf = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !HostBuf) return (NTSTATUS)0xC000009AL;

    memset(HostBuf, 0, AllocBytes);
    auto* Us = (UNICODE_STRING*)HostBuf;
    Us->Length = ByteLen;
    Us->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
    Us->Buffer = (PWSTR)(BufUc + sizeof(UNICODE_STRING));
    memcpy(HostBuf + sizeof(UNICODE_STRING), DosPath.c_str(), ByteLen + sizeof(wchar_t));
    *HostNameInfo = (PVOID)BufUc;
    return STATUS_SUCCESS;
}

static bool RunIrpCompletionRoutines(uint64_t IrpUcAddr, _IRP* HostIrp) {
    if (!HostIrp) return true;
    constexpr UCHAR kSlPendingReturned = 0x01;
    constexpr UCHAR kSlInvokeOnCancel  = 0x20;
    constexpr UCHAR kSlInvokeOnSuccess = 0x40;
    constexpr UCHAR kSlInvokeOnError   = 0x80;
    constexpr NTSTATUS kStatusMoreProcessingRequired = (NTSTATUS)0xC0000016L;

    int Guard = 0;
    while (HostIrp->CurrentLocation >= 1 && HostIrp->CurrentLocation <= HostIrp->StackCount && Guard++ < 32) {
        uint64_t StackUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation;
        auto* Sp = StackUc ? (_IO_STACK_LOCATION*)UnicornMem::UcToHost(StackUc) : nullptr;
        if (Sp && (Sp->Control & kSlPendingReturned)) {
            HostIrp->PendingReturned = 1;
        }

        HostIrp->CurrentLocation++;
        HostIrp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)(StackUc + sizeof(_IO_STACK_LOCATION));

        if (!Sp)
            break;

        uint64_t CompFn = (uint64_t)Sp->CompletionRoutine;
        uint64_t CompCtx = (uint64_t)Sp->Context;
        UCHAR Ctrl = Sp->Control;
        uint64_t CurSlotDevUc = (uint64_t)Sp->DeviceObject;
        Sp->CompletionRoutine = nullptr;
        Sp->Context = nullptr;
        Sp->Control = 0;

        uint64_t SafeDevUc = IoConsumeCompletionDeviceOverride(StackUc);
        if (CompFn != 0) {
            NTSTATUS CurSt = HostIrp->IoStatus.Status;
            bool ShouldInvoke =
                ((CurSt >= 0) && (Ctrl & kSlInvokeOnSuccess)) ||
                ((CurSt < 0)  && (Ctrl & kSlInvokeOnError)) ||
                ((HostIrp->Cancel != 0) && (Ctrl & kSlInvokeOnCancel));
            if (ShouldInvoke) {
                uint64_t HigherDevUc = SafeDevUc;
                if (!HigherDevUc && HostIrp->CurrentLocation <= HostIrp->StackCount) {
                    if (auto* HigherSp = (_IO_STACK_LOCATION*)UnicornMem::UcToHost((uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation)) {
                        HigherDevUc = (uint64_t)HigherSp->DeviceObject;
                    }
                }
                if (!HigherDevUc) {
                    HigherDevUc = CurSlotDevUc;
                }

                uint64_t CompRet = 0;
                uint8_t CurIrql = UnicornEmu::GetEngineIrql(UnicornThread::GetCurrentEngine());
                bool Ran = false;
                {
                    std::shared_lock<std::shared_mutex> SGuard(UnicornEmu::EngineLock);
                    auto SIt = UnicornEmu::SentinelMap.find(CompFn);
                    if (SIt != UnicornEmu::SentinelMap.end() && SIt->second.HostFunc) {
                        auto HostComp = reinterpret_cast<NTSTATUS(NTAPI*)(_DEVICE_OBJECT*, _IRP*, PVOID)>(SIt->second.HostFunc);
                        SGuard.unlock();
                        CompRet = (uint64_t)(uint32_t)HostComp((_DEVICE_OBJECT*)HigherDevUc, (_IRP*)IrpUcAddr, (PVOID)CompCtx);
                        Ran = true;
                    }
                }
                if (!Ran) {
                    Ran = UnicornEmu::InvokeGuestFunction(
                        CompFn, HigherDevUc, IrpUcAddr, CompCtx, 0, 3, &CompRet, CurIrql);
                }
                if (SafeDevUc) {
                    IoDereferenceDeviceIfValid(SafeDevUc);
                    SafeDevUc = 0;
                }
                if (Ran && (NTSTATUS)(uint32_t)CompRet == kStatusMoreProcessingRequired) {
                    Logger::Log("{CYN}IofCompleteRequest: CompletionRoutine 0x%llx returned STATUS_MORE_PROCESSING_REQUIRED -> halting completion{RESET}\n",
                        CompFn);
                    return false;
                }
            }
        }
        if (SafeDevUc) {
            IoDereferenceDeviceIfValid(SafeDevUc);
        }
    }
    return true;
}

void h_IofCompleteRequest(void* pirp, CHAR boost) {
    (void)boost;
    __try {
        uint64_t IrpUcAddr = (uint64_t)pirp;
        auto HostIrp = (_IRP*)UcPtr((_IRP*)pirp);
        if (!HostIrp) return;

        Logger::Log("{GRY}IofCompleteRequest: IRP=0x%llx Status=0x%08x Info=%llu{RESET}\n",
            IrpUcAddr, HostIrp->IoStatus.Status, HostIrp->IoStatus.Information);

        if (!RunIrpCompletionRoutines(IrpUcAddr, HostIrp)) {
            return;
        }

        #define IRP_BUFFERED_IO   0x00000010
        #define IRP_INPUT_OPERATION 0x00000040

        const bool IsNtError = (((uint32_t)HostIrp->IoStatus.Status) >> 30) == 3u;
        if (!IsNtError &&
            (HostIrp->Flags & IRP_BUFFERED_IO) &&
            (HostIrp->Flags & IRP_INPUT_OPERATION) &&
            HostIrp->IoStatus.Information > 0) {
            auto SysBuf = UcPtr((void*)HostIrp->AssociatedIrp.SystemBuffer);
            auto UserBuf = UcPtr(HostIrp->UserBuffer);
            if (SysBuf && UserBuf && SysBuf != UserBuf) {
                size_t CopyLen = (size_t)HostIrp->IoStatus.Information;
                size_t MaxBound = ~(size_t)0;
                if (IoFinalizeSecondaryIrpOnComplete(IrpUcAddr, HostIrp, &MaxBound) && CopyLen > MaxBound) {
                    CopyLen = MaxBound;
                }
                __try {
                    if (CopyLen > 0)
                        memcpy(UserBuf, SysBuf, CopyLen);
                } __except (EXCEPTION_EXECUTE_HANDLER) {
                    Logger::Log("{RED}IofCompleteRequest: exception copying SystemBuffer->UserBuffer{RESET}\n");
                }
            }
        }

        if (HostIrp->UserIosb) {
            __try {
                auto HostUserIosb = (_IO_STATUS_BLOCK*)UcPtr((_IO_STATUS_BLOCK*)HostIrp->UserIosb);
                if (HostUserIosb) {
                    HostUserIosb->Status = HostIrp->IoStatus.Status;
                    HostUserIosb->Information = HostIrp->IoStatus.Information;
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                Logger::Log("{RED}IofCompleteRequest: exception writing UserIosb{RESET}\n");
            }
        }

        if (HostIrp->UserEvent) {
            __try {
                h_KeSetEvent(HostIrp->UserEvent, 0, FALSE);
            } __except (EXCEPTION_EXECUTE_HANDLER) {
                Logger::Log("{RED}IofCompleteRequest: exception signaling UserEvent{RESET}\n");
            }
        }

        const NTSTATUS FinalStatus = HostIrp->IoStatus.Status;
        const ULONG_PTR FinalInfo = HostIrp->IoStatus.Information;
        IoFinalizeSecondaryIrpOnComplete(IrpUcAddr, HostIrp, nullptr);
        IoManager::SignalCompletion(IrpUcAddr, FinalStatus, FinalInfo);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}IofCompleteRequest: outer exception 0x%08x{RESET}\n", GetExceptionCode());
    }
}

PVOID h_IoCreateNotificationEvent(PUNICODE_STRING EventName, PHANDLE EventHandle) {
    return ObjectDirectoryManager::CreateOrOpenIoNamedEvent(EventName, EventHandle, NotificationEvent);
}

PVOID h_IoCreateSynchronizationEvent(PUNICODE_STRING EventName, PHANDLE EventHandle) {
    return ObjectDirectoryManager::CreateOrOpenIoNamedEvent(EventName, EventHandle, SynchronizationEvent);
}

PVOID h_IoGetRelatedDeviceObject(PVOID FileObject) {
    if (FileObject) {
        if (auto* HostFo = (_FILE_OBJECT*)UnicornMem::UcToHost((uint64_t)FileObject)) {
            if (HostFo->Vpb) {
                if (const auto* HostVpb = (const uint8_t*)UnicornMem::UcToHost((uint64_t)HostFo->Vpb)) {
                    auto* VpbDev = *(_DEVICE_OBJECT* const*)(HostVpb + 0x08); // x64 _VPB::DeviceObject
                    if (VpbDev)
                        return h_IoGetAttachedDevice(VpbDev);
                }
            }
            if (HostFo->DeviceObject)
                return h_IoGetAttachedDevice(HostFo->DeviceObject);
        }
    }
    return h_IoGetAttachedDevice((_DEVICE_OBJECT*)DeviceTracker::GetFirst());
}

PVOID h_IoGetRequestorProcess(PVOID Irp) {
    if (Irp) {
        if (auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp)) {
            if (HostIrp->Tail.Overlay.Thread) {
                if (void* Proc = h_IoThreadToProcess(HostIrp->Tail.Overlay.Thread))
                    return Proc;
            }
        }
    }
    return h_PsGetCurrentProcess();
}

ULONG h_IoGetRequestorProcessId(PVOID Irp) {
    void* Proc = h_IoGetRequestorProcess(Irp);
    if (Proc) {
        return (ULONG)(uintptr_t)h_PsGetProcessId((_EPROCESS*)Proc);
    }
    return 4;
}

NTSTATUS h_IoCreateDeviceSecure(_DRIVER_OBJECT* DriverObject, ULONG DeviceExtensionSize, PUNICODE_STRING DeviceName, DWORD DeviceType,
    ULONG DeviceCharacteristics, BOOLEAN Exclusive, PUNICODE_STRING DefaultSDDLString, void* DeviceClassGuid, _DEVICE_OBJECT** DeviceObject) {
    (void)DefaultSDDLString; (void)DeviceClassGuid;
    Logger::Log("{CYN}IoCreateDeviceSecure: forwarding to IoCreateDevice (SDDL/GUID ignored){RESET}\n");
    return h_IoCreateDevice(DriverObject, DeviceExtensionSize, DeviceName, DeviceType, DeviceCharacteristics, Exclusive, DeviceObject);
}
