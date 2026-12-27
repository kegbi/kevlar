#include "include/common.h"
#include "api/io/io_removelock_wdm.h"
#include "api/io/io_device.h"
#include "api/ex/ex_pool.h"
#include "api/ex/ex_sync.h"
#include "api/ke/ke_event.h"
#include "api/mm/mm_mdl.h"
#include "api/nt/nt_registry.h"
#include "api/ob/ob_directory.h"
#include "core/registry/virtual_fs.h"
#include <algorithm>
#include <cstring>
#include <cwctype>
#include <deque>
#include <filesystem>
#include <map>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

// Exact x64 WDK IO_REMOVE_LOCK_COMMON_BLOCK layout (0x20 bytes)
struct GuestIoRemoveLockCommon {
    BOOLEAN Removed;
    UCHAR Reserved[3];
    LONG IoCount;
    _KEVENT RemoveEvent;
};
static_assert(offsetof(GuestIoRemoveLockCommon, IoCount) == 0x04, "IoCount offset must be 0x04");
static_assert(offsetof(GuestIoRemoveLockCommon, RemoveEvent) == 0x08, "RemoveEvent offset must be 0x08");

void h_IoInitializeRemoveLockEx(PVOID Lock, ULONG AllocateTag, ULONG MaxLockedMinutes, ULONG HighWatermark, ULONG RemlockSize) {
    (void)AllocateTag; (void)MaxLockedMinutes; (void)HighWatermark;
    if (!Lock) return;
    auto* Host = (uint8_t*)UcPtr(Lock);
    if (!Host) return;
    ULONG ClearSz = (RemlockSize >= sizeof(GuestIoRemoveLockCommon)) ? RemlockSize : (ULONG)sizeof(GuestIoRemoveLockCommon);
    if (ClearSz > 0x200u) ClearSz = (ULONG)sizeof(GuestIoRemoveLockCommon);
    uint64_t LockVa = (uint64_t)Lock;
    uint64_t AllocBase = 0, AllocSz = 0;
    void* AllocHost = nullptr;
    if (UnicornMem::FindAllocation(LockVa, AllocBase, AllocHost, AllocSz) && LockVa >= AllocBase) {
        uint64_t Avail = (AllocBase + AllocSz > LockVa) ? (AllocBase + AllocSz - LockVa) : 0;
        if (Avail < sizeof(GuestIoRemoveLockCommon)) return;
        if (ClearSz > Avail) ClearSz = (ULONG)Avail;
    }
    memset(Host, 0, ClearSz);
    auto* Common = (GuestIoRemoveLockCommon*)Host;
    Common->Removed = FALSE;
    Common->IoCount = 1;
    h_KeInitializeEvent((_KEVENT*)(LockVa + offsetof(GuestIoRemoveLockCommon, RemoveEvent)), SynchronizationEvent, FALSE);
}

NTSTATUS h_IoAcquireRemoveLockEx(PVOID RemoveLock, PVOID Tag, PCSTR File, ULONG Line, ULONG RemlockSize) {
    (void)Tag; (void)File; (void)Line; (void)RemlockSize;
    if (!RemoveLock) return STATUS_INVALID_PARAMETER;
    auto* Common = (GuestIoRemoveLockCommon*)UcPtr(RemoveLock);
    if (!Common) return STATUS_INVALID_PARAMETER;
    _InterlockedIncrement((volatile LONG*)&Common->IoCount);
    if (Common->Removed) {
        if (_InterlockedDecrement((volatile LONG*)&Common->IoCount) == 0) {
            h_KeSetEvent((_KEVENT*)((uint64_t)RemoveLock + offsetof(GuestIoRemoveLockCommon, RemoveEvent)), 0, FALSE);
        }
        return (NTSTATUS)0xC0000056L; // STATUS_DELETE_PENDING
    }
    return STATUS_SUCCESS;
}

void h_IoReleaseRemoveLockEx(PVOID RemoveLock, PVOID Tag, ULONG RemlockSize) {
    (void)Tag; (void)RemlockSize;
    if (!RemoveLock) return;
    auto* Common = (GuestIoRemoveLockCommon*)UcPtr(RemoveLock);
    if (!Common) return;
    LONG NewCount = _InterlockedDecrement((volatile LONG*)&Common->IoCount);
    if (NewCount == 0 && Common->Removed) {
        h_KeSetEvent((_KEVENT*)((uint64_t)RemoveLock + offsetof(GuestIoRemoveLockCommon, RemoveEvent)), 0, FALSE);
    }
}

void h_IoReleaseRemoveLockAndWaitEx(PVOID RemoveLock, PVOID Tag, ULONG RemlockSize) {
    (void)Tag; (void)RemlockSize;
    if (!RemoveLock) return;
    auto* Common = (GuestIoRemoveLockCommon*)UcPtr(RemoveLock);
    if (!Common) return;
    Common->Removed = TRUE;
    LONG Rem = _InterlockedDecrement((volatile LONG*)&Common->IoCount);
    if (Rem > 0) {
        uint64_t EvUc = (uint64_t)RemoveLock + offsetof(GuestIoRemoveLockCommon, RemoveEvent);
        h_KeWaitForSingleObject((PVOID)EvUc, nullptr, nullptr, FALSE, nullptr);
    }
}

NTSTATUS h_IoCreateDriver(PUNICODE_STRING DriverName, PVOID InitializationFunction) {
    if (!InitializationFunction) return STATUS_INVALID_PARAMETER;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return (NTSTATUS)0xC000009AL;

    std::wstring NameStr;
    if (DriverName) {
        if (const auto* HostUs = UcPtr(DriverName)) {
            if (HostUs->Buffer && HostUs->Length >= sizeof(wchar_t)) {
                if (const auto* Buf = UcPtr(HostUs->Buffer)) {
                    NameStr.assign(Buf, HostUs->Length / sizeof(wchar_t));
                }
            }
        }
    }
    if (NameStr.empty()) NameStr = L"\\Driver\\KevlarDynDriver";

    size_t NameBytes = (NameStr.size() + 1) * sizeof(wchar_t);
    uint64_t DrvUc = UnicornMem::AllocateVariable(Uc, sizeof(_DRIVER_OBJECT) + NameBytes + 16, "IoCreatedDriver");
    auto* HostDrv = DrvUc ? (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvUc) : nullptr;
    if (!DrvUc || !HostDrv) return (NTSTATUS)0xC000009AL;
    memset(HostDrv, 0, sizeof(_DRIVER_OBJECT) + NameBytes + 16);
    HostDrv->Type = 4;
    HostDrv->Size = sizeof(_DRIVER_OBJECT);
    uint64_t NameUc = DrvUc + sizeof(_DRIVER_OBJECT);
    memcpy((uint8_t*)HostDrv + sizeof(_DRIVER_OBJECT), NameStr.c_str(), NameBytes);
    HostDrv->DriverName.Length = (USHORT)(NameStr.size() * sizeof(wchar_t));
    HostDrv->DriverName.MaximumLength = (USHORT)NameBytes;
    HostDrv->DriverName.Buffer = (PWSTR)NameUc;

    uint64_t RetRax = 0;
    bool Ok = UnicornEmu::InvokeGuestFunction((uint64_t)InitializationFunction, DrvUc, 0, 0, 0, 2, &RetRax, 0);
    NTSTATUS InitSt = Ok ? (NTSTATUS)(uint32_t)RetRax : (NTSTATUS)0xC0000001L;
    if (InitSt < 0) {
        UnicornMem::FreePool(Uc, DrvUc);
    } else {
        ObjectDirectoryManager::RegisterSyntheticDriverName(NameStr);
        ObjectDirectoryManager::RegisterNamedObjectPath(DrvUc, NameStr);
    }
    return InitSt;
}

void h_IoBuildPartialMdl(PMDL SourceMdl, PMDL TargetMdl, PVOID VirtualAddress, ULONG Length) {
    if (!SourceMdl || !TargetMdl) return;
    auto* Src = UcPtr(SourceMdl);
    auto* Dst = UcPtr(TargetMdl);
    if (!Src || !Dst) return;

    uint64_t SrcBase = (uint64_t)Src->StartVa;
    uint64_t SrcStart = SrcBase + Src->ByteOffset;
    uint64_t ReqVa = (uint64_t)VirtualAddress;
    if (Length == 0) {
        uint64_t SrcEnd = SrcStart + Src->ByteCount;
        Length = (ReqVa < SrcEnd) ? (ULONG)(SrcEnd - ReqVa) : 0u;
    }

    Dst->Next = nullptr;
    Dst->MdlFlags = 0x0010u /*MDL_PARTIAL*/;
    if (Src->MdlFlags & 0x0002u /*MDL_PAGES_LOCKED*/) Dst->MdlFlags |= 0x0002u;
    if (Src->MdlFlags & 0x0004u /*MDL_SOURCE_IS_NONPAGED_POOL*/) Dst->MdlFlags |= 0x0004u;
    Dst->Process = Src->Process;
    Dst->StartVa = (PVOID)(ReqVa & ~0xFFFULL);
    Dst->ByteOffset = (ULONG)(ReqVa & 0xFFFULL);
    Dst->ByteCount = Length;
    if ((Src->MdlFlags & (0x0001u | 0x0004u)) && Src->MappedSystemVa && ReqVa >= SrcStart) {
        Dst->MappedSystemVa = (PVOID)((uint64_t)Src->MappedSystemVa + (ReqVa - SrcStart));
        Dst->MdlFlags |= 0x0001u /*MDL_MAPPED_TO_SYSTEM_VA*/;
    }

    uint64_t StartPageIdx = ((ReqVa & ~0xFFFULL) >= SrcBase) ? (((ReqVa & ~0xFFFULL) - SrcBase) >> 12) : 0;
    uint64_t PageCount = (PAGE_ALIGN_UP((uint64_t)Dst->ByteOffset + Length)) >> 12;
    if (PageCount == 0) PageCount = 1;
    uint64_t SrcPfns = (Src->Size > sizeof(MDL)) ? ((Src->Size - sizeof(MDL)) / sizeof(ULONG_PTR)) : 0;
    uint64_t DstPfns = (Dst->Size > sizeof(MDL)) ? ((Dst->Size - sizeof(MDL)) / sizeof(ULONG_PTR)) : 0;
    uint64_t CopyCount = (std::min)(PageCount, DstPfns);
    if (StartPageIdx < SrcPfns) {
        CopyCount = (std::min)(CopyCount, SrcPfns - StartPageIdx);
        auto* SrcArr = (const ULONG_PTR*)(Src + 1);
        auto* DstArr = (ULONG_PTR*)(Dst + 1);
        for (uint64_t I = 0; I < CopyCount; ++I) {
            DstArr[I] = SrcArr[StartPageIdx + I];
        }
    }
}

void h_IoReuseIrp(PVOID Irp, NTSTATUS Iostatus) {
    if (!Irp) return;
    auto* HostIrp = (_IRP*)UcPtr((_IRP*)Irp);
    if (!HostIrp) return;
    SHORT SavedType = HostIrp->Type;
    USHORT SavedSize = HostIrp->Size;
    CHAR SavedStackCount = HostIrp->StackCount;
    UCHAR SavedAllocFlags = HostIrp->AllocationFlags;
    if (SavedSize < sizeof(_IRP)) return;
    memset(HostIrp, 0, SavedSize);
    HostIrp->Type = SavedType ? SavedType : (SHORT)6;
    HostIrp->Size = SavedSize;
    HostIrp->StackCount = (SavedStackCount > 0) ? SavedStackCount : (CHAR)1;
    HostIrp->AllocationFlags = SavedAllocFlags;
    HostIrp->IoStatus.Status = Iostatus;
    HostIrp->CurrentLocation = (CHAR)(HostIrp->StackCount + 1);
    uint64_t FirstSlotUc = (uint64_t)Irp + sizeof(_IRP);
    HostIrp->Tail.Overlay.CurrentStackLocation = (_IO_STACK_LOCATION*)(FirstSlotUc + (uint64_t)HostIrp->StackCount * sizeof(_IO_STACK_LOCATION));
}

NTSTATUS h_IoOpenDeviceRegistryKey(PVOID DeviceObject, ULONG DevInstKeyType, ACCESS_MASK DesiredAccess, PHANDLE DevInstRegKey) {
    (void)DesiredAccess;
    auto* HostOut = DevInstRegKey ? UcPtr(DevInstRegKey) : nullptr;
    if (!DeviceObject || !HostOut) return STATUS_INVALID_PARAMETER;
    (void)DevInstKeyType;
    char KeyName[96] = {};
    snprintf(KeyName, sizeof(KeyName), "DEV_%llx_%u", (unsigned long long)(uint64_t)DeviceObject, DevInstKeyType);
    std::wstring NtKey = L"\\Registry\\Machine\\System\\CurrentControlSet\\Enum\\ROOT\\KEVLAR\\";
    for (const char* P = KeyName; *P; ++P) NtKey.push_back((wchar_t)(unsigned char)*P);
    std::wstring LocalPath = VirtualReg::NtRegPathToLocalW(NtKey.c_str());
    if (LocalPath.empty()) return (NTSTATUS)0xC000003AL;
    std::error_code Ec;
    std::filesystem::create_directories(VirtualReg::ToLongFsPathW(LocalPath), Ec);
    if (Ec) return (NTSTATUS)0xC0000001L;
    *HostOut = VRegHandleManager::AllocateHandle(LocalPath);
    return STATUS_SUCCESS;
}

namespace {
struct DevPropRecord {
    ULONG Type = 0;
    std::vector<uint8_t> Data;
};
struct DevPropKeyHash {
    GUID FmtId{};
    ULONG Pid = 0;
    bool operator<(const DevPropKeyHash& O) const {
        int C = memcmp(&FmtId, &O.FmtId, sizeof(GUID));
        if (C != 0) return C < 0;
        return Pid < O.Pid;
    }
};
std::mutex gDevPropMu;
std::map<std::pair<uint64_t, DevPropKeyHash>, DevPropRecord> gDevProps;
} // namespace

NTSTATUS h_IoGetDevicePropertyData(
    PVOID Pdo, PVOID PropertyKey, LCID Lcid, ULONG Flags,
    ULONG Size, PVOID Data, PULONG RequiredSize, PULONG Type)
{
    (void)Lcid; (void)Flags;
    auto* HostReq = RequiredSize ? UcPtr(RequiredSize) : nullptr;
    auto* HostType = Type ? UcPtr(Type) : nullptr;
    auto* HostKey = PropertyKey ? (const uint8_t*)UcPtr(PropertyKey) : nullptr;
    if (!Pdo || !HostKey || !HostReq) return STATUS_INVALID_PARAMETER;

    DevPropKeyHash K{};
    memcpy(&K.FmtId, HostKey, sizeof(GUID));
    memcpy(&K.Pid, HostKey + sizeof(GUID), sizeof(ULONG));

    std::lock_guard<std::mutex> G(gDevPropMu);
    auto It = gDevProps.find({ (uint64_t)Pdo, K });
    if (It == gDevProps.end()) {
        *HostReq = 0;
        if (HostType) *HostType = 0;
        return (NTSTATUS)0xC0000225L; // STATUS_NOT_FOUND
    }
    const auto& Rec = It->second;
    *HostReq = (ULONG)Rec.Data.size();
    if (HostType) *HostType = Rec.Type;
    if (Size < Rec.Data.size() || !Data) return (NTSTATUS)0xC0000023L;
    auto* HostData = UcPtr(Data);
    if (!HostData) return STATUS_ACCESS_VIOLATION;
    if (!Rec.Data.empty()) memcpy(HostData, Rec.Data.data(), Rec.Data.size());
    return STATUS_SUCCESS;
}

NTSTATUS h_IoSetDevicePropertyData(
    PVOID Pdo, PVOID PropertyKey, LCID Lcid, ULONG Flags,
    ULONG Type, ULONG Size, PVOID Data)
{
    (void)Lcid; (void)Flags;
    auto* HostKey = PropertyKey ? (const uint8_t*)UcPtr(PropertyKey) : nullptr;
    if (!Pdo || !HostKey) return STATUS_INVALID_PARAMETER;
    if (Size > 0 && !Data) return STATUS_INVALID_PARAMETER;

    DevPropKeyHash K{};
    memcpy(&K.FmtId, HostKey, sizeof(GUID));
    memcpy(&K.Pid, HostKey + sizeof(GUID), sizeof(ULONG));

    DevPropRecord Rec{};
    Rec.Type = Type;
    if (Size > 0) {
        auto* HostData = (const uint8_t*)UcPtr(Data);
        if (!HostData) return STATUS_ACCESS_VIOLATION;
        Rec.Data.assign(HostData, HostData + Size);
    }
    std::lock_guard<std::mutex> G(gDevPropMu);
    if (Size == 0 && Type == 0) gDevProps.erase({ (uint64_t)Pdo, K });
    else gDevProps[{ (uint64_t)Pdo, K }] = std::move(Rec);
    return STATUS_SUCCESS;
}

BOOLEAN h_IoIs32bitProcess(PVOID Irp) {
    (void)Irp;
    return FALSE;
}

BOOLEAN h_IoIsWdmVersionAvailable(UCHAR MajorVersion, UCHAR MinorVersion) {
    if (MajorVersion < 6) return TRUE;
    if (MajorVersion == 6 && MinorVersion <= 3) return TRUE;
    return FALSE;
}

PGENERIC_MAPPING h_IoGetFileObjectGenericMapping() {
    static uint64_t sMappingUc = 0;
    if (!sMappingUc) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        if (!Uc) return nullptr;
        sMappingUc = UnicornMem::AllocateVariable(Uc, sizeof(GENERIC_MAPPING), "IoFileGenericMapping");
        if (auto* HostGm = (PGENERIC_MAPPING)UnicornMem::UcToHost(sMappingUc)) {
            HostGm->GenericRead    = FILE_GENERIC_READ;
            HostGm->GenericWrite   = FILE_GENERIC_WRITE;
            HostGm->GenericExecute = FILE_GENERIC_EXECUTE;
            HostGm->GenericAll     = FILE_ALL_ACCESS;
        }
    }
    return (PGENERIC_MAPPING)sMappingUc;
}

NTSTATUS h_PoRequestPowerIrp(
    PVOID DeviceObject, UCHAR MinorFunction, ULONG PowerState,
    PVOID CompletionFunction, PVOID Context, PVOID* Irp)
{
    if (!DeviceObject) return STATUS_INVALID_PARAMETER;
    auto* HostIrpOut = Irp ? UcPtr(Irp) : nullptr;
    auto* HostDev = (_DEVICE_OBJECT*)UcPtr(DeviceObject);
    if (!HostDev) return STATUS_INVALID_PARAMETER;

    CCHAR Slots = (HostDev->StackSize > 0) ? HostDev->StackSize : 1;
    uint64_t IrpUc = (uint64_t)h_IoAllocateIrp(Slots, FALSE);
    if (!IrpUc) return (NTSTATUS)0xC000009AL;
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost(IrpUc);
    uint64_t NextSlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation - sizeof(_IO_STACK_LOCATION);
    if (auto* NextSp = (_IO_STACK_LOCATION*)UnicornMem::UcToHost(NextSlotUc)) {
        NextSp->MajorFunction = 0x16u; // IRP_MJ_POWER
        NextSp->MinorFunction = MinorFunction;
        NextSp->DeviceObject = (_DEVICE_OBJECT*)DeviceObject;
        NextSp->Parameters.Others.Argument3 = (PVOID)(uintptr_t)PowerState;
    }
    if (HostIrpOut) *HostIrpOut = nullptr;
    HostIrp->IoStatus.Status = STATUS_SUCCESS;
    HostIrp->IoStatus.Information = 0;
    if (CompletionFunction) {
        const uint64_t IoStatusVa = IrpUc + offsetof(_IRP, IoStatus);
        UnicornEmu::InvokeGuestFunction(
            (uint64_t)CompletionFunction,
            (uint64_t)DeviceObject,
            (uint64_t)MinorFunction,
            (uint64_t)PowerState,
            (uint64_t)Context,
            5,
            nullptr,
            0,
            0xFFFFFFFFu,
            0x20000ULL,
            IoStatusVa);
    }
    h_IoFreeIrp((PVOID)IrpUc);
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwPowerInformation(
    ULONG InformationLevel, PVOID InputBuffer, ULONG InputBufferLength,
    PVOID OutputBuffer, ULONG OutputBufferLength)
{
    (void)InputBuffer; (void)InputBufferLength;
    auto* HostOut = OutputBuffer ? (uint8_t*)UcPtr(OutputBuffer) : nullptr;
    auto CheckOutSpan = [&](ULONG MinBytes) -> bool {
        if (OutputBufferLength < MinBytes || !HostOut) return false;
        uint64_t OutVa = (uint64_t)OutputBuffer;
        uint64_t AllocBase = 0, AllocSz = 0;
        void* AllocHost = nullptr;
        if (UnicornMem::FindAllocation(OutVa, AllocBase, AllocHost, AllocSz) && OutVa >= AllocBase) {
            if (OutputBufferLength > (AllocBase + AllocSz - OutVa)) return false;
        }
        return true;
    };
    if (InformationLevel == 11u /*SystemPowerInformation*/) {
        if (!CheckOutSpan(16u)) return (NTSTATUS)0xC0000023L;
        memset(HostOut, 0, OutputBufferLength);
        return STATUS_SUCCESS;
    }
    if (InformationLevel == 12u /*ProcessorInformation*/) {
        if (!CheckOutSpan(24u)) return (NTSTATUS)0xC0000023L;
        memset(HostOut, 0, OutputBufferLength);
        *(ULONG*)(HostOut + 4) = 3400u; // MaxMhz
        *(ULONG*)(HostOut + 8) = 3400u; // CurrentMhz
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0xC00000BBL; // STATUS_NOT_SUPPORTED
}

PVOID h_ExAllocateFromLookasideListEx(PVOID Lookaside) {
    return h_ExAllocateFromNPagedLookasideList(Lookaside);
}

void h_ExFreeToLookasideListEx(PVOID Lookaside, PVOID Entry) {
    h_ExFreeToNPagedLookasideList(Lookaside, Entry);
}

// ---------- Cache-aware rundown protection ----------
struct GuestRundownCacheAware {
    _EX_RUNDOWN_REF* RunRefs;
    PVOID PoolToFree;
    ULONG RunRefSize;
    ULONG Number;
    _EX_RUNDOWN_REF Embedded;
};

ULONG h_ExSizeOfRundownProtectionCacheAware() {
    return (ULONG)sizeof(GuestRundownCacheAware);
}

void h_ExInitializeRundownProtectionCacheAware(PVOID RunRefCacheAware, SIZE_T RunRefSize) {
    (void)RunRefSize;
    if (!RunRefCacheAware) return;
    auto* Host = (GuestRundownCacheAware*)UcPtr(RunRefCacheAware);
    if (!Host) return;
    memset(Host, 0, sizeof(*Host));
    Host->RunRefs = (_EX_RUNDOWN_REF*)((uint64_t)RunRefCacheAware + offsetof(GuestRundownCacheAware, Embedded));
    Host->RunRefSize = sizeof(_EX_RUNDOWN_REF);
    Host->Number = 1;
    h_ExInitializeRundownProtection(Host->RunRefs);
}

PVOID h_ExAllocateCacheAwareRundownProtection(uint32_t PoolType, ULONG PoolTag) {
    (void)PoolType;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t Addr = UnicornMem::AllocatePoolWithTag(Uc, sizeof(GuestRundownCacheAware), PoolTag ? PoolTag : 'arCE');
    if (!Addr) return nullptr;
    h_ExInitializeRundownProtectionCacheAware((PVOID)Addr, sizeof(GuestRundownCacheAware));
    if (auto* Host = (GuestRundownCacheAware*)UnicornMem::UcToHost(Addr)) {
        Host->PoolToFree = (PVOID)Addr;
    }
    return (PVOID)Addr;
}

void h_ExFreeCacheAwareRundownProtection(PVOID RunRefCacheAware) {
    if (!RunRefCacheAware) return;
    if (UnicornMem::IsTracked((uint64_t)RunRefCacheAware)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, (uint64_t)RunRefCacheAware);
    }
}

static _EX_RUNDOWN_REF* GetCacheAwareRef(PVOID RunRefCacheAware) {
    auto* Host = RunRefCacheAware ? (GuestRundownCacheAware*)UcPtr(RunRefCacheAware) : nullptr;
    if (!Host) return nullptr;
    if (Host->RunRefs) return Host->RunRefs;
    return (_EX_RUNDOWN_REF*)((uint64_t)RunRefCacheAware + offsetof(GuestRundownCacheAware, Embedded));
}

BOOLEAN h_ExAcquireRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    auto* Ref = GetCacheAwareRef(RunRefCacheAware);
    return Ref ? h_ExAcquireRundownProtection(Ref) : FALSE;
}

void h_ExReleaseRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    if (auto* Ref = GetCacheAwareRef(RunRefCacheAware)) h_ExReleaseRundownProtection(Ref);
}

void h_ExWaitForRundownProtectionReleaseCacheAware(PVOID RunRefCacheAware) {
    if (auto* Ref = GetCacheAwareRef(RunRefCacheAware)) h_ExWaitForRundownProtectionRelease(Ref);
}

void h_ExReInitializeRundownProtectionCacheAware(PVOID RunRefCacheAware) {
    if (auto* Ref = GetCacheAwareRef(RunRefCacheAware)) h_ExInitializeRundownProtection(Ref);
}

CHAR h_ExGetPreviousMode() {
    if (auto* Eth = UnicornThread::GetCurrentEthread()) {
        return Eth->Tcb.PreviousMode;
    }
    return 0; // KernelMode
}

BOOLEAN h_KeIsExecutingDpc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    return (UnicornEmu::GetEngineIrql(Uc) >= 2u /*DISPATCH_LEVEL*/) ? TRUE : FALSE;
}

PVOID h_MmAllocateNonCachedMemory(SIZE_T NumberOfBytes) {
    if (NumberOfBytes == 0) return nullptr;
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    return (PVOID)UnicornMem::AllocatePoolWithTag(Uc, PAGE_ALIGN_UP(NumberOfBytes), 'ncMM');
}

void h_MmFreeNonCachedMemory(PVOID BaseAddress, SIZE_T NumberOfBytes) {
    (void)NumberOfBytes;
    if (BaseAddress && UnicornMem::IsTracked((uint64_t)BaseAddress)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, (uint64_t)BaseAddress);
    }
}

void h_PureCall() {
    Logger::Log("{RED}[CRT] _purecall invoked in guest driver!{RESET}\n");
}

NTSTATUS h_DbgkWerCaptureLiveKernelDump(
    PCWSTR ComponentName, ULONG BugCheckCode, ULONG_PTR BugCheckParameter1,
    ULONG_PTR BugCheckParameter2, ULONG_PTR BugCheckParameter3, ULONG_PTR BugCheckParameter4,
    PVOID Context, ULONG ContextSize, ULONG Flags)
{
    (void)ComponentName; (void)BugCheckCode; (void)BugCheckParameter1;
    (void)BugCheckParameter2; (void)BugCheckParameter3; (void)BugCheckParameter4;
    (void)Context; (void)ContextSize; (void)Flags;
    return (NTSTATUS)0xC00000BBL; // STATUS_NOT_SUPPORTED
}

// ---------- StartIo attributes, driver reg key, WHEA, and HID minidriver ----------
struct StartIoAttrEntry {
    bool DeferredStartIo = false;
    bool NonCancelable = false;
};

struct WheaSourceEntry {
    ULONG Type = 0;
    uint64_t ConfigVa = 0;
    uint32_t HeaderWord = 0;
};

struct WheaErrorReportEntry {
    uint64_t PacketVa = 0;
    uint8_t Header[16] = {};
    uint32_t HeaderLen = 0;
};

struct GuestHidMinidriverRegistration {
    ULONG Revision;
    ULONG Pad0;
    uint64_t DriverObject;
    uint64_t RegistryPath;
    ULONG DeviceExtensionSize;
    BOOLEAN DevicesArePolled;
    UCHAR Reserved[3];
};
static_assert(sizeof(GuestHidMinidriverRegistration) == 0x20, "HID_MINIDRIVER_REGISTRATION must be 0x20 bytes");

struct HidMinidriverRecord {
    ULONG Revision = 0;
    uint64_t DriverObject = 0;
    uint64_t RegistryPath = 0;
    ULONG DeviceExtensionSize = 0;
    bool DevicesArePolled = false;
};

constexpr size_t kMaxWheaEntries = 64u;

// Leaf mutexes: never invoke guest callbacks or allocate/free pool while held.
std::mutex gStartIoAttrMu;
std::unordered_map<uint64_t, StartIoAttrEntry> gStartIoAttrs;

std::mutex gWheaMu;
std::unordered_map<ULONG, WheaSourceEntry> gWheaErrorSources;
std::deque<WheaErrorReportEntry> gWheaErrorReports;

std::mutex gHidMinidriverMu;
std::unordered_map<uint64_t, HidMinidriverRecord> gHidMinidrivers;
std::unordered_map<uint64_t, bool> gHidPresence;

uc_engine* CurrentWdmUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsOwnedWdmPoolBase(uint64_t Va) {
    if (!Va) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(Va);
    return It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr;
}

void RegisterHidExport(const char* Name, PVOID Fn) {
    Provider::AddFuncImpl(Name, Fn);
    std::string Qual = std::string("hidclass.sys!") + Name;
    std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
    Provider::function_providers[Qual] = Fn;
    Provider::hook_return_widths[Fn] = 8;
}

std::wstring SanitizeServiceName(std::wstring Raw) {
    size_t Slash = Raw.find_last_of(L"\\/");
    if (Slash != std::wstring::npos) {
        Raw = Raw.substr(Slash + 1);
    }
    while (!Raw.empty() && (Raw.back() == L'\0' || Raw.back() == L' ')) {
        Raw.pop_back();
    }
    for (wchar_t& C : Raw) {
        if (C < 0x20 || C == L'<' || C == L'>' || C == L':' || C == L'"' ||
            C == L'/' || C == L'\\' || C == L'|' || C == L'?' || C == L'*') {
            C = L'_';
        }
    }
    if (Raw.empty() || Raw == L"." || Raw == L"..") {
        return L"KevlarDriver";
    }
    return Raw;
}

void h_IoSetStartIoAttributes(PVOID DeviceObject, BOOLEAN DeferredStartIo, BOOLEAN NonCancelable) {
    if (!DeviceObject || !UcPtr(DeviceObject)) return;
    std::lock_guard<std::mutex> Guard(gStartIoAttrMu);
    gStartIoAttrs[(uint64_t)DeviceObject] = StartIoAttrEntry{ DeferredStartIo != 0, NonCancelable != 0 };
}

NTSTATUS h_IoOpenDriverRegistryKey(PVOID DriverObject, ULONG RegKeyType, ACCESS_MASK DesiredAccess, ULONG Flags, PHANDLE DriverRegKey) {
    if (!DriverObject || !DriverRegKey || Flags != 0) {
        return STATUS_INVALID_PARAMETER;
    }
    const wchar_t* SubKey = nullptr;
    switch (RegKeyType) {
    case 0u: SubKey = L"Parameters"; break;
    case 1u: SubKey = L"PersistentState"; break;
    case 2u: SubKey = L"SharedState"; break;
    default: return STATUS_INVALID_PARAMETER;
    }
    auto* Uc = CurrentWdmUc();
    if (!Uc) return (NTSTATUS)0xC000009AL;
    if (!UcPtr(DriverObject) || !UcPtr(DriverRegKey)) {
        return STATUS_INVALID_PARAMETER;
    }

    std::wstring DrvName;
    UnicornMem::ReadGuestUnicodeString(Uc, (uint64_t)DriverObject + offsetof(_DRIVER_OBJECT, DriverName), DrvName, 256);
    std::wstring ServiceName = SanitizeServiceName(std::move(DrvName));
    std::wstring NtKeyPath = L"\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet001\\Services\\" + ServiceName + L"\\" + SubKey;

    size_t StrBytes = (NtKeyPath.size() + 1) * sizeof(wchar_t);
    size_t OaOff = 0u;
    size_t UsOff = 0x30u;
    size_t BufOff = 0x40u;
    uint64_t TmpUc = UnicornMem::AllocatePoolWithTag(Uc, BufOff + StrBytes, 'krDI');
    if (!TmpUc) return (NTSTATUS)0xC000009AL;

    uint64_t OaUc = TmpUc + OaOff;
    uint64_t UsUc = TmpUc + UsOff;
    uint64_t StrUc = TmpUc + BufOff;

    OBJECT_ATTRIBUTES Oa{};
    Oa.Length = sizeof(OBJECT_ATTRIBUTES);
    Oa.ObjectName = (PUNICODE_STRING)UsUc;
    Oa.Attributes = 0x240u; // OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE

    UNICODE_STRING Us{};
    Us.Length = (USHORT)(NtKeyPath.size() * sizeof(wchar_t));
    Us.MaximumLength = (USHORT)StrBytes;
    Us.Buffer = (PWSTR)StrUc;

    bool Wrote = UnicornMem::WriteGuestBytes(Uc, OaUc, &Oa, sizeof(Oa)) &&
                 UnicornMem::WriteGuestBytes(Uc, UsUc, &Us, sizeof(Us)) &&
                 UnicornMem::WriteGuestBytes(Uc, StrUc, NtKeyPath.c_str(), StrBytes);
    NTSTATUS St = STATUS_INVALID_PARAMETER;
    if (Wrote) {
        ACCESS_MASK Access = DesiredAccess ? DesiredAccess : (ACCESS_MASK)0x000F003Fu;
        St = h_ZwCreateKey(DriverRegKey, Access, (OBJECT_ATTRIBUTES*)OaUc, 0, nullptr, 0, nullptr);
    }
    if (IsOwnedWdmPoolBase(TmpUc)) {
        UnicornMem::FreePool(Uc, TmpUc);
    }
    return St;
}

NTSTATUS h_WheaConfigureErrorSource(ULONG Type, PVOID Configuration) {
    if (!Configuration) return STATUS_INVALID_PARAMETER;
    auto* Uc = CurrentWdmUc();
    uint32_t HeaderWord = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Configuration, &HeaderWord, sizeof(HeaderWord))) {
        return STATUS_INVALID_PARAMETER;
    }
    std::lock_guard<std::mutex> Guard(gWheaMu);
    if (gWheaErrorSources.size() < kMaxWheaEntries || gWheaErrorSources.find(Type) != gWheaErrorSources.end()) {
        gWheaErrorSources[Type] = WheaSourceEntry{ Type, (uint64_t)Configuration, HeaderWord };
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_WheaReportHwError(PVOID ErrorPacket) {
    if (!ErrorPacket) return STATUS_INVALID_PARAMETER;
    auto* Uc = CurrentWdmUc();
    WheaErrorReportEntry Entry{};
    Entry.PacketVa = (uint64_t)ErrorPacket;
    if (UnicornMem::ReadGuestBytes(Uc, Entry.PacketVa, Entry.Header, sizeof(Entry.Header))) {
        Entry.HeaderLen = sizeof(Entry.Header);
    } else if (UnicornMem::ReadGuestBytes(Uc, Entry.PacketVa, Entry.Header, 4)) {
        Entry.HeaderLen = 4;
    } else {
        return STATUS_INVALID_PARAMETER;
    }
    std::lock_guard<std::mutex> Guard(gWheaMu);
    if (gWheaErrorReports.size() >= kMaxWheaEntries) gWheaErrorReports.pop_front();
    gWheaErrorReports.push_back(Entry);
    return STATUS_SUCCESS;
}

NTSTATUS h_HidRegisterMinidriver(PVOID Registration) {
    if (!Registration) return STATUS_INVALID_PARAMETER;
    auto* Uc = CurrentWdmUc();
    GuestHidMinidriverRegistration Reg{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Registration, &Reg, sizeof(Reg))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (!Reg.DriverObject) return STATUS_INVALID_PARAMETER;
    HidMinidriverRecord Rec{};
    Rec.Revision = Reg.Revision;
    Rec.DriverObject = Reg.DriverObject;
    Rec.RegistryPath = Reg.RegistryPath;
    Rec.DeviceExtensionSize = Reg.DeviceExtensionSize;
    Rec.DevicesArePolled = (Reg.DevicesArePolled != 0);
    std::lock_guard<std::mutex> Guard(gHidMinidriverMu);
    gHidMinidrivers[Rec.DriverObject] = Rec;
    return STATUS_SUCCESS;
}

NTSTATUS h_HidNotifyPresence(PVOID DeviceObject, BOOLEAN IsPresent) {
    if (!DeviceObject || !UcPtr(DeviceObject)) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gHidMinidriverMu);
    gHidPresence[(uint64_t)DeviceObject] = (IsPresent != 0);
    return STATUS_SUCCESS;
}

NTSTATUS h_IoQueryFileInformation(
    PVOID FileObjectPtr,
    ULONG FileInformationClass,
    ULONG Length,
    PVOID FileInformation,
    PULONG ReturnedLength)
{
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    auto SetRetLen = [&](ULONG Val) {
        if (ReturnedLength) {
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnedLength, &Val, sizeof(Val));
        }
    };
    SetRetLen(0);

    if (!FileObjectPtr || !ReturnedLength) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Length > 0 && !FileInformation) {
        return STATUS_INVALID_PARAMETER;
    }

    _FILE_OBJECT Fo{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)FileObjectPtr, &Fo, sizeof(Fo))) {
        return STATUS_INVALID_PARAMETER;
    }

    // Extract optional FileName UTF-16LE bytes from guest memory (bounded).
    std::vector<uint8_t> NameBytes;
    if (Fo.FileName.Length > 0 && Fo.FileName.Buffer) {
        const size_t ReadLen = (Fo.FileName.Length <= 4096u) ? (size_t)Fo.FileName.Length : 4096u;
        NameBytes.resize(ReadLen);
        if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Fo.FileName.Buffer, NameBytes.data(), ReadLen)) {
            NameBytes.clear();
        }
    }

    // Query backing VirtualFs file attributes/size if a matching local path exists.
    bool IsDirectory = false;
    uint64_t FileSizeBytes = 0;
    uint32_t FileAttrs = FILE_ATTRIBUTE_NORMAL;
    uint64_t Timestamp100Ns = 0x01DB000000000000ULL;
    if (!NameBytes.empty() && NameBytes.size() >= sizeof(wchar_t)) {
        std::wstring NtName((const wchar_t*)NameBytes.data(), NameBytes.size() / sizeof(wchar_t));
        std::wstring LocalPath = VirtualFs::NtPathToLocalW(NtName.c_str(), nullptr);
        if (!LocalPath.empty()) {
            WIN32_FILE_ATTRIBUTE_DATA Fad{};
            if (GetFileAttributesExW(LocalPath.c_str(), GetFileExInfoStandard, &Fad)) {
                FileAttrs = Fad.dwFileAttributes;
                IsDirectory = (Fad.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0;
                FileSizeBytes = ((uint64_t)Fad.nFileSizeHigh << 32) | (uint64_t)Fad.nFileSizeLow;
                Timestamp100Ns = ((uint64_t)Fad.ftLastWriteTime.dwHighDateTime << 32) | (uint64_t)Fad.ftLastWriteTime.dwLowDateTime;
            }
        }
    }
    const uint64_t AllocSizeBytes = (FileSizeBytes + 0xFFFULL) & ~0xFFFULL;
    const uint64_t IndexNumber = 0x100000ULL | (((uint64_t)FileObjectPtr >> 4) & 0x000FFFFFULL);

    constexpr NTSTATUS kStatusInvalidInfoClass = (NTSTATUS)0xC0000003L;
    constexpr NTSTATUS kStatusInfoLengthMismatch = (NTSTATUS)0xC0000004L;
    constexpr NTSTATUS kStatusBufferOverflow = (NTSTATUS)0x80000005L;

    auto FillBasic = [&](uint8_t* Buf) {
        memcpy(Buf + 0x00, &Timestamp100Ns, 8); // CreationTime
        memcpy(Buf + 0x08, &Timestamp100Ns, 8); // LastAccessTime
        memcpy(Buf + 0x10, &Timestamp100Ns, 8); // LastWriteTime
        memcpy(Buf + 0x18, &Timestamp100Ns, 8); // ChangeTime
        memcpy(Buf + 0x20, &FileAttrs, 4);      // FileAttributes
    };
    auto FillStandard = [&](uint8_t* Buf) {
        memcpy(Buf + 0x00, &AllocSizeBytes, 8); // AllocationSize
        memcpy(Buf + 0x08, &FileSizeBytes, 8);  // EndOfFile
        uint32_t Links = 1u;
        memcpy(Buf + 0x10, &Links, 4);          // NumberOfLinks
        Buf[0x14] = Fo.DeletePending ? 1u : 0u; // DeletePending
        Buf[0x15] = IsDirectory ? 1u : 0u;      // Directory
    };
    auto FillInternal = [&](uint8_t* Buf) {
        memcpy(Buf + 0x00, &IndexNumber, 8);
    };
    auto FillEa = [&](uint8_t* Buf) {
        uint32_t EaSize = 0;
        memcpy(Buf + 0x00, &EaSize, 4);
    };
    auto FillPosition = [&](uint8_t* Buf) {
        uint64_t Pos = (uint64_t)Fo.CurrentByteOffset.QuadPart;
        memcpy(Buf + 0x00, &Pos, 8);
    };
    auto WriteOut = [&](const void* Data, ULONG Size) -> NTSTATUS {
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FileInformation, Data, Size)) {
            return STATUS_ACCESS_VIOLATION;
        }
        SetRetLen(Size);
        return STATUS_SUCCESS;
    };

    switch (FileInformationClass) {
    case 4: { // FileBasicInformation (40B)
        if (Length < 40u) return kStatusInfoLengthMismatch;
        uint8_t Buf[40] = {};
        FillBasic(Buf);
        return WriteOut(Buf, 40u);
    }
    case 5: { // FileStandardInformation (24B)
        if (Length < 24u) return kStatusInfoLengthMismatch;
        uint8_t Buf[24] = {};
        FillStandard(Buf);
        return WriteOut(Buf, 24u);
    }
    case 6: { // FileInternalInformation (8B)
        if (Length < 8u) return kStatusInfoLengthMismatch;
        uint8_t Buf[8] = {};
        FillInternal(Buf);
        return WriteOut(Buf, 8u);
    }
    case 7: { // FileEaInformation (4B)
        if (Length < 4u) return kStatusInfoLengthMismatch;
        uint8_t Buf[4] = {};
        FillEa(Buf);
        return WriteOut(Buf, 4u);
    }
    case 9: { // FileNameInformation (4 + FileNameLength)
        if (Length < 4u) return kStatusInfoLengthMismatch;
        const ULONG FullNameLen = (ULONG)NameBytes.size();
        const ULONG FullSize = 4u + FullNameLen;
        const bool Overflow = (Length < FullSize);
        const ULONG CopyNameLen = Overflow ? (Length - 4u) : FullNameLen;
        std::vector<uint8_t> Buf(4u + CopyNameLen, 0);
        memcpy(Buf.data(), &FullNameLen, 4);
        if (CopyNameLen > 0) memcpy(Buf.data() + 4, NameBytes.data(), CopyNameLen);
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FileInformation, Buf.data(), Buf.size())) {
            return STATUS_ACCESS_VIOLATION;
        }
        SetRetLen((ULONG)Buf.size());
        return Overflow ? kStatusBufferOverflow : STATUS_SUCCESS;
    }
    case 14: { // FilePositionInformation (8B)
        if (Length < 8u) return kStatusInfoLengthMismatch;
        uint8_t Buf[8] = {};
        FillPosition(Buf);
        return WriteOut(Buf, 8u);
    }
    case 18: { // FileAllInformation (100B header + 4 + FileNameLength)
        constexpr ULONG kBaseSize = 100u; // Basic(40)+Std(24)+Int(8)+Ea(4)+Access(4)+Pos(8)+Mode(4)+Align(4)+NameLen(4)
        if (Length < kBaseSize) return kStatusInfoLengthMismatch;
        const ULONG FullNameLen = (ULONG)NameBytes.size();
        const ULONG FullSize = kBaseSize + FullNameLen;
        const bool Overflow = (Length < FullSize);
        const ULONG CopyNameLen = Overflow ? (Length - kBaseSize) : FullNameLen;
        std::vector<uint8_t> Buf(kBaseSize + CopyNameLen, 0);
        FillBasic(Buf.data() + 0x00);
        FillStandard(Buf.data() + 0x28);
        FillInternal(Buf.data() + 0x40);
        FillEa(Buf.data() + 0x48);
        uint32_t AccessFlags = 0x0012019Fu; // GENERIC_READ | GENERIC_WRITE style access
        memcpy(Buf.data() + 0x4C, &AccessFlags, 4);
        FillPosition(Buf.data() + 0x50);
        memcpy(Buf.data() + 0x60, &FullNameLen, 4);
        if (CopyNameLen > 0) memcpy(Buf.data() + kBaseSize, NameBytes.data(), CopyNameLen);
        if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)FileInformation, Buf.data(), Buf.size())) {
            return STATUS_ACCESS_VIOLATION;
        }
        SetRetLen((ULONG)Buf.size());
        return Overflow ? kStatusBufferOverflow : STATUS_SUCCESS;
    }
    case 34: { // FileNetworkOpenInformation (56B)
        if (Length < 56u) return kStatusInfoLengthMismatch;
        uint8_t Buf[56] = {};
        memcpy(Buf + 0x00, &Timestamp100Ns, 8);
        memcpy(Buf + 0x08, &Timestamp100Ns, 8);
        memcpy(Buf + 0x10, &Timestamp100Ns, 8);
        memcpy(Buf + 0x18, &Timestamp100Ns, 8);
        memcpy(Buf + 0x20, &AllocSizeBytes, 8);
        memcpy(Buf + 0x28, &FileSizeBytes, 8);
        memcpy(Buf + 0x30, &FileAttrs, 4);
        return WriteOut(Buf, 56u);
    }
    default:
        return kStatusInvalidInfoClass;
    }
}

} // namespace

void IoRemoveLockWdm::RegisterIoRemoveLockWdmExports() {
    Provider::AddFuncImpl("IoInitializeRemoveLockEx", h_IoInitializeRemoveLockEx);
    Provider::AddFuncImpl("IoAcquireRemoveLockEx", h_IoAcquireRemoveLockEx);
    Provider::AddFuncImpl("IoReleaseRemoveLockEx", h_IoReleaseRemoveLockEx);
    Provider::AddFuncImpl("IoReleaseRemoveLockAndWaitEx", h_IoReleaseRemoveLockAndWaitEx);
    Provider::AddFuncImpl("IoCreateDriver", h_IoCreateDriver);
    Provider::AddFuncImpl("IoBuildPartialMdl", h_IoBuildPartialMdl);
    Provider::AddFuncImpl("IoReuseIrp", h_IoReuseIrp);
    Provider::AddFuncImpl("IoOpenDeviceRegistryKey", h_IoOpenDeviceRegistryKey);
    Provider::AddFuncImpl("IoOpenDriverRegistryKey", h_IoOpenDriverRegistryKey);
    Provider::AddFuncImpl("IoSetStartIoAttributes", h_IoSetStartIoAttributes);
    Provider::AddFuncImpl("IoGetDevicePropertyData", h_IoGetDevicePropertyData);
    Provider::AddFuncImpl("IoSetDevicePropertyData", h_IoSetDevicePropertyData);
    Provider::AddFuncImpl("IoIs32bitProcess", h_IoIs32bitProcess);
    Provider::AddFuncImpl("IoIsWdmVersionAvailable", h_IoIsWdmVersionAvailable);
    Provider::AddFuncImpl("IoGetFileObjectGenericMapping", h_IoGetFileObjectGenericMapping);
    Provider::AddFuncImpl("IoQueryFileInformation", h_IoQueryFileInformation);
    Provider::AddFuncImpl("PoRequestPowerIrp", h_PoRequestPowerIrp);
    Provider::AddFuncImpl("ZwPowerInformation", h_ZwPowerInformation);
    Provider::AddFuncImpl("NtPowerInformation", h_ZwPowerInformation);
    Provider::AddFuncImpl("ExAllocateFromLookasideListEx", h_ExAllocateFromLookasideListEx);
    Provider::AddFuncImpl("ExFreeToLookasideListEx", h_ExFreeToLookasideListEx);
    Provider::AddFuncImpl("ExInitializeRundownProtectionCacheAware", h_ExInitializeRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExSizeOfRundownProtectionCacheAware", h_ExSizeOfRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExAllocateCacheAwareRundownProtection", h_ExAllocateCacheAwareRundownProtection);
    Provider::AddFuncImpl("ExFreeCacheAwareRundownProtection", h_ExFreeCacheAwareRundownProtection);
    Provider::AddFuncImpl("ExAcquireRundownProtectionCacheAware", h_ExAcquireRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExReleaseRundownProtectionCacheAware", h_ExReleaseRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExWaitForRundownProtectionReleaseCacheAware", h_ExWaitForRundownProtectionReleaseCacheAware);
    Provider::AddFuncImpl("ExReInitializeRundownProtectionCacheAware", h_ExReInitializeRundownProtectionCacheAware);
    Provider::AddFuncImpl("ExGetPreviousMode", h_ExGetPreviousMode);
    Provider::AddFuncImpl("KeIsExecutingDpc", h_KeIsExecutingDpc);
    Provider::AddFuncImpl("MmAllocateNonCachedMemory", h_MmAllocateNonCachedMemory);
    Provider::AddFuncImpl("MmFreeNonCachedMemory", h_MmFreeNonCachedMemory);
    Provider::AddFuncImpl("_purecall", h_PureCall);
    Provider::AddFuncImpl("DbgkWerCaptureLiveKernelDump", h_DbgkWerCaptureLiveKernelDump);
    Provider::AddFuncImpl("WheaConfigureErrorSource", h_WheaConfigureErrorSource);
    Provider::AddFuncImpl("WheaReportHwError", h_WheaReportHwError);
    RegisterHidExport("HidRegisterMinidriver", (PVOID)h_HidRegisterMinidriver);
    RegisterHidExport("HidNotifyPresence", (PVOID)h_HidNotifyPresence);
}

void IoRemoveLockWdm::ResetAll() {
    { std::lock_guard<std::mutex> G(gDevPropMu); gDevProps.clear(); }
    { std::lock_guard<std::mutex> G(gStartIoAttrMu); gStartIoAttrs.clear(); }
    { std::lock_guard<std::mutex> G(gWheaMu); gWheaErrorSources.clear(); gWheaErrorReports.clear(); }
    { std::lock_guard<std::mutex> G(gHidMinidriverMu); gHidMinidrivers.clear(); gHidPresence.clear(); }
}
