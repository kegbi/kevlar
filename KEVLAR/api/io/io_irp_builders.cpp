#include "include/common.h"
#include "io_device.h"
#include "api/ex/ex_misc.h"
#include "api/ke/ke_event.h"
#include "api/mm/mm_mdl.h"
#include "api/ob/ob_directory.h"
#include "core/io/io_manager.h"
#include "core/process/unicorn_threading.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cstddef>
#include <cstdio>
#include <ostream>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

struct KevlarDevObjExtension {
    SHORT Type;
    USHORT Size;
    ULONG Pad0;
    _DEVICE_OBJECT* DeviceObject;
    ULONG PowerFlags;
    ULONG Pad1;
    void* Dope;
    ULONG ExtensionFlags;
    ULONG Pad2;
    void* DeviceNode;
    _DEVICE_OBJECT* AttachedTo; // +0x30 on x64 Windows
    LONG StartIoCount;
    LONG StartIoKey;
    ULONG StartIoFlags;
    ULONG Pad3;
    void* Vpb;
};
static_assert(offsetof(KevlarDevObjExtension, AttachedTo) == 0x30, "KevlarDevObjExtension::AttachedTo must be at +0x30");
static_assert(sizeof(KevlarDevObjExtension) == 0x50, "KevlarDevObjExtension size must be 0x50");

struct SecondaryIrpMeta {
    uint64_t OwnedSystemBufferUc = 0;
    uint64_t OwnedMdlUc = 0;
    size_t MaxOutputBytes = 0;
    bool HasOutputBound = false;
    bool AutoFreeIrpOnComplete = false;
    bool OutputFlushed = false;
};

std::mutex gDevStackMu;
std::unordered_map<uint64_t, uint64_t> gAttachedToMap; // UpperDevUc -> LowerDevUc
std::vector<uint64_t> gShutdownDevices;

std::mutex gSecIrpMu;
std::unordered_map<uint64_t, SecondaryIrpMeta> gSecondaryIrps;

bool IsValidGuestDeviceObject(uint64_t ObjUc, _DEVICE_OBJECT*& OutHostDev) {
    OutHostDev = nullptr;
    if (!ObjUc)
        return false;
    auto* Host = (_DEVICE_OBJECT*)UnicornMem::UcToHost(ObjUc);
    if (!Host)
        return false;
    if (Host->Type != 3 || Host->Size < sizeof(_DEVICE_OBJECT))
        return false;
    OutHostDev = Host;
    return true;
}

KevlarDevObjExtension* ResolveDevObjExtension(_DEVICE_OBJECT* HostDev) {
    if (!HostDev || !HostDev->DeviceObjectExtension)
        return nullptr;
    return (KevlarDevObjExtension*)UnicornMem::UcToHost((uint64_t)HostDev->DeviceObjectExtension);
}

void SetLowerAttachmentLocked(uint64_t UpperUc, _DEVICE_OBJECT* UpperHost, uint64_t LowerUc) {
    if (LowerUc) {
        gAttachedToMap[UpperUc] = LowerUc;
    } else {
        gAttachedToMap.erase(UpperUc);
    }
    if (auto* Ext = ResolveDevObjExtension(UpperHost)) {
        Ext->AttachedTo = (_DEVICE_OBJECT*)LowerUc;
    }
}

uint64_t GetLowerAttachmentLocked(uint64_t UpperUc, _DEVICE_OBJECT* UpperHost) {
    if (auto* Ext = ResolveDevObjExtension(UpperHost)) {
        if (Ext->AttachedTo)
            return (uint64_t)Ext->AttachedTo;
    }
    auto It = gAttachedToMap.find(UpperUc);
    return (It != gAttachedToMap.end()) ? It->second : 0ULL;
}

uint64_t WalkTopAttachedDeviceLocked(uint64_t StartDevUc) {
    uint64_t CurUc = StartDevUc;
    for (int Hop = 0; CurUc && Hop < 32; ++Hop) {
        _DEVICE_OBJECT* HostDev = nullptr;
        if (!IsValidGuestDeviceObject(CurUc, HostDev))
            break;
        uint64_t NextUc = (uint64_t)HostDev->AttachedDevice;
        if (!NextUc || NextUc == CurUc || NextUc == StartDevUc)
            break;
        _DEVICE_OBJECT* NextHost = nullptr;
        if (!IsValidGuestDeviceObject(NextUc, NextHost))
            break;
        CurUc = NextUc;
    }
    return CurUc;
}

void PropagateStackSizesUpwardLocked(uint64_t BaseLowerUc) {
    uint64_t LowerUc = BaseLowerUc;
    for (int Hop = 0; LowerUc && Hop < 32; ++Hop) {
        _DEVICE_OBJECT* LowerHost = nullptr;
        if (!IsValidGuestDeviceObject(LowerUc, LowerHost))
            break;
        uint64_t UpperUc = (uint64_t)LowerHost->AttachedDevice;
        _DEVICE_OBJECT* UpperHost = nullptr;
        if (!UpperUc || UpperUc == LowerUc || !IsValidGuestDeviceObject(UpperUc, UpperHost))
            break;
        CCHAR BaseSlots = (LowerHost->StackSize > 0) ? LowerHost->StackSize : 1;
        UpperHost->StackSize = (BaseSlots < 64) ? (CCHAR)(BaseSlots + 1) : 64;
        LowerUc = UpperUc;
    }
}

void FreeSecondaryIrpResources(uc_engine* Uc, const SecondaryIrpMeta& Meta) {
    if (Meta.OwnedMdlUc && UnicornMem::IsTracked(Meta.OwnedMdlUc)) {
        h_IoFreeMdl((PMDL)Meta.OwnedMdlUc);
    }
    if (Meta.OwnedSystemBufferUc && UnicornMem::IsTracked(Meta.OwnedSystemBufferUc)) {
        UnicornMem::FreePool(Uc, Meta.OwnedSystemBufferUc);
    }
}

PVOID BuildFsdRequestCommon(
    ULONG MajorFunction,
    _DEVICE_OBJECT* DeviceObject,
    PVOID Buffer,
    ULONG Length,
    PLARGE_INTEGER StartingOffset,
    _KEVENT* Event,
    void* IoStatusBlock,
    bool AutoFreeOnComplete)
{
    _DEVICE_OBJECT* HostDev = nullptr;
    if (!IsValidGuestDeviceObject((uint64_t)DeviceObject, HostDev))
        return nullptr;

    if (MajorFunction != 0x03u /*IRP_MJ_READ*/ &&
        MajorFunction != 0x04u /*IRP_MJ_WRITE*/ &&
        MajorFunction != 0x09u /*IRP_MJ_FLUSH_BUFFERS*/ &&
        MajorFunction != 0x10u /*IRP_MJ_SHUTDOWN*/ &&
        MajorFunction != 0x16u /*IRP_MJ_POWER*/ &&
        MajorFunction != 0x1Bu /*IRP_MJ_PNP*/) {
        return nullptr;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return nullptr;

    CCHAR Slots = (HostDev->StackSize > 0) ? HostDev->StackSize : 1;
    uint64_t IrpUc = (uint64_t)h_IoAllocateIrp(Slots, FALSE);
    auto* HostIrp = IrpUc ? (_IRP*)UnicornMem::UcToHost(IrpUc) : nullptr;
    if (!IrpUc || !HostIrp)
        return nullptr;

    uint64_t NextSlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation - sizeof(_IO_STACK_LOCATION);
    auto* NextSp = (_IO_STACK_LOCATION*)UnicornMem::UcToHost(NextSlotUc);
    if (!NextSp) {
        h_IoFreeIrp((PVOID)IrpUc);
        return nullptr;
    }

    HostIrp->UserIosb = (_IO_STATUS_BLOCK*)IoStatusBlock;
    HostIrp->UserEvent = Event;
    HostIrp->RequestorMode = 0; // KernelMode
    HostIrp->Tail.Overlay.Thread = (_ETHREAD*)UnicornThread::GetCurrentEthreadUc();

    NextSp->MajorFunction = (UCHAR)MajorFunction;
    NextSp->DeviceObject = DeviceObject;

    SecondaryIrpMeta Meta{};
    Meta.AutoFreeIrpOnComplete = AutoFreeOnComplete;

    if (MajorFunction == 0x03u || MajorFunction == 0x04u) {
        LARGE_INTEGER OffVal{};
        if (StartingOffset) {
            if (const auto* HostOff = UcPtr(StartingOffset))
                OffVal = *HostOff;
        }
        NextSp->Parameters.Read.Length = Length;
        NextSp->Parameters.Read.ByteOffset = OffVal;

        if ((HostDev->Flags & 0x04u) != 0) { // DO_BUFFERED_IO
            if (Length > 0) {
                uint64_t SysBufUc = UnicornMem::AllocatePoolWithTag(Uc, Length, 'bFSI');
                void* SysHost = SysBufUc ? UnicornMem::UcToHost(SysBufUc) : nullptr;
                if (!SysBufUc || !SysHost) {
                    h_IoFreeIrp((PVOID)IrpUc);
                    return nullptr;
                }
                memset(SysHost, 0, Length);
                if (MajorFunction == 0x04u && Buffer) {
                    if (const void* SrcHost = UnicornMem::UcToHost((uint64_t)Buffer))
                        memcpy(SysHost, SrcHost, Length);
                    else
                        uc_mem_read(Uc, (uint64_t)Buffer, SysHost, Length);
                }
                HostIrp->AssociatedIrp.SystemBuffer = (PVOID)SysBufUc;
                HostIrp->Flags |= 0x10u | 0x20u; // IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER
                Meta.OwnedSystemBufferUc = SysBufUc;
                if (MajorFunction == 0x03u) {
                    HostIrp->UserBuffer = Buffer;
                    HostIrp->Flags |= 0x40u; // IRP_INPUT_OPERATION
                    Meta.HasOutputBound = true;
                    Meta.MaxOutputBytes = Length;
                }
            }
        } else if ((HostDev->Flags & 0x10u) != 0) { // DO_DIRECT_IO
            if (Length > 0 && Buffer) {
                PMDL Mdl = h_IoAllocateMdl(Buffer, Length, FALSE, FALSE, (_IRP*)IrpUc);
                if (!Mdl) {
                    h_IoFreeIrp((PVOID)IrpUc);
                    return nullptr;
                }
                h_MmBuildMdlForNonPagedPool(Mdl);
                HostIrp->MdlAddress = Mdl;
                Meta.OwnedMdlUc = (uint64_t)Mdl;
            }
        } else {
            HostIrp->UserBuffer = Buffer;
        }
    }

    {
        std::lock_guard<std::mutex> Guard(gSecIrpMu);
        gSecondaryIrps[IrpUc] = Meta;
    }

    Logger::Log("{CYN}\tIoBuild%sFsdRequest: MJ=0x%02x Dev=0x%llx Len=%u -> IRP=0x%llx{RESET}\n",
        AutoFreeOnComplete ? "Synchronous" : "Asynchronous",
        (unsigned)MajorFunction, (uint64_t)DeviceObject, Length, IrpUc);
    return (PVOID)IrpUc;
}

} // namespace

void IoInitDevObjExtension(uint64_t DevUc, _DEVICE_OBJECT* HostDev, uint64_t ExtUc, void* HostExt) {
    if (!HostDev || !ExtUc || !HostExt)
        return;
    memset(HostExt, 0, sizeof(KevlarDevObjExtension));
    auto* Ext = (KevlarDevObjExtension*)HostExt;
    Ext->Type = 13; // IO_TYPE_DEVICE_OBJECT_EXTENSION
    Ext->Size = (USHORT)sizeof(KevlarDevObjExtension);
    Ext->DeviceObject = (_DEVICE_OBJECT*)DevUc;
    Ext->AttachedTo = nullptr;
    HostDev->DeviceObjectExtension = (_DEVOBJ_EXTENSION*)ExtUc;
}

bool IoReferenceDeviceIfValid(uint64_t ObjUc) {
    _DEVICE_OBJECT* HostDev = nullptr;
    if (!IsValidGuestDeviceObject(ObjUc, HostDev))
        return false;
    _InterlockedIncrement((volatile LONG*)&HostDev->ReferenceCount);
    return true;
}

bool IoDereferenceDeviceIfValid(uint64_t ObjUc) {
    _DEVICE_OBJECT* HostDev = nullptr;
    if (!IsValidGuestDeviceObject(ObjUc, HostDev))
        return false;
    LONG Cur = HostDev->ReferenceCount;
    while (Cur > 0) {
        LONG Prev = _InterlockedCompareExchange((volatile LONG*)&HostDev->ReferenceCount, Cur - 1, Cur);
        if (Prev == Cur)
            break;
        Cur = Prev;
    }
    return true;
}

PVOID h_IoGetAttachedDevice(_DEVICE_OBJECT* DeviceObject) {
    if (!DeviceObject)
        return nullptr;
    std::lock_guard<std::mutex> Guard(gDevStackMu);
    return (PVOID)WalkTopAttachedDeviceLocked((uint64_t)DeviceObject);
}

PVOID h_IoGetAttachedDeviceReference(_DEVICE_OBJECT* DeviceObject) {
    if (!DeviceObject)
        return nullptr;
    uint64_t TopUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        TopUc = WalkTopAttachedDeviceLocked((uint64_t)DeviceObject);
    }
    IoReferenceDeviceIfValid(TopUc);
    return (PVOID)TopUc;
}

static NTSTATUS AttachDeviceToDeviceStackInternal(
    _DEVICE_OBJECT* SourceDevice,
    _DEVICE_OBJECT* TargetDevice,
    _DEVICE_OBJECT** OutAttachedTo)
{
    if (!SourceDevice || !TargetDevice || SourceDevice == TargetDevice)
        return STATUS_INVALID_PARAMETER;

    uint64_t SrcUc = (uint64_t)SourceDevice;
    uint64_t TargetUc = (uint64_t)TargetDevice;
    _DEVICE_OBJECT* SrcHost = nullptr;
    _DEVICE_OBJECT* TargetHost = nullptr;
    if (!IsValidGuestDeviceObject(SrcUc, SrcHost) || !IsValidGuestDeviceObject(TargetUc, TargetHost)) {
        if (OutAttachedTo) *OutAttachedTo = nullptr;
        return (NTSTATUS)0xC000000EL; // STATUS_NO_SUCH_DEVICE
    }

    std::lock_guard<std::mutex> Guard(gDevStackMu);
    if (GetLowerAttachmentLocked(SrcUc, SrcHost) != 0) {
        if (OutAttachedTo) *OutAttachedTo = nullptr;
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t TopTargetUc = WalkTopAttachedDeviceLocked(TargetUc);
    // Reject cycles if SourceDevice already sits in TargetDevice's chain
    for (uint64_t Walk = TopTargetUc, Hop = 0; Walk && Hop < 32; ++Hop) {
        if (Walk == SrcUc) {
            if (OutAttachedTo) *OutAttachedTo = nullptr;
            return STATUS_INVALID_PARAMETER;
        }
        _DEVICE_OBJECT* WalkHost = nullptr;
        if (!IsValidGuestDeviceObject(Walk, WalkHost))
            break;
        Walk = GetLowerAttachmentLocked(Walk, WalkHost);
    }

    _DEVICE_OBJECT* TopHost = nullptr;
    if (!IsValidGuestDeviceObject(TopTargetUc, TopHost)) {
        if (OutAttachedTo) *OutAttachedTo = nullptr;
        return (NTSTATUS)0xC000000EL;
    }

    if (OutAttachedTo) {
        *OutAttachedTo = (_DEVICE_OBJECT*)TopTargetUc;
    }
    TopHost->AttachedDevice = SourceDevice;
    SetLowerAttachmentLocked(SrcUc, SrcHost, TopTargetUc);

    SrcHost->AlignmentRequirement = TopHost->AlignmentRequirement;
    SrcHost->SectorSize = TopHost->SectorSize;
    if ((SrcHost->Flags & 0x14u) == 0) {
        SrcHost->Flags |= (TopHost->Flags & 0x14u); // Propagate DO_BUFFERED_IO / DO_DIRECT_IO if unset
    }
    if ((TopHost->Flags & 0x80u /*DO_DEVICE_INITIALIZING*/) == 0) {
        SrcHost->Flags &= ~0x80u;
    }
    PropagateStackSizesUpwardLocked(TopTargetUc);

    Logger::Log("{GRN}\tIoAttachDeviceToDeviceStackSafe: src=0x%llx -> top=0x%llx (StackSize=%d){RESET}\n",
        SrcUc, TopTargetUc, (int)SrcHost->StackSize);
    return STATUS_SUCCESS;
}

_DEVICE_OBJECT* h_IoAttachDeviceToDeviceStack(_DEVICE_OBJECT* SourceDevice, _DEVICE_OBJECT* TargetDevice) {
    _DEVICE_OBJECT* AttachedTo = nullptr;
    NTSTATUS St = AttachDeviceToDeviceStackInternal(SourceDevice, TargetDevice, &AttachedTo);
    return (St >= 0) ? AttachedTo : nullptr;
}

NTSTATUS h_IoAttachDeviceToDeviceStackSafe(
    _DEVICE_OBJECT* SourceDevice,
    _DEVICE_OBJECT* TargetDevice,
    _DEVICE_OBJECT** AttachedToDeviceObject)
{
    if (!SourceDevice || !TargetDevice || !AttachedToDeviceObject || SourceDevice == TargetDevice)
        return STATUS_INVALID_PARAMETER;

    auto* HostOutPtr = UcPtr(AttachedToDeviceObject);
    if (!HostOutPtr)
        return STATUS_ACCESS_VIOLATION;

    return AttachDeviceToDeviceStackInternal(SourceDevice, TargetDevice, HostOutPtr);
}

NTSTATUS h_IoAttachDevice(_DEVICE_OBJECT* SourceDevice, PUNICODE_STRING TargetDevice, _DEVICE_OBJECT** AttachedDevice) {
    if (!SourceDevice || !TargetDevice || !AttachedDevice)
        return STATUS_INVALID_PARAMETER;
    auto* HostUs = UcPtr(TargetDevice);
    if (!HostUs || !HostUs->Buffer || HostUs->Length < sizeof(wchar_t))
        return (NTSTATUS)0xC0000033L; // STATUS_OBJECT_NAME_INVALID
    const auto* HostW = UcPtr(HostUs->Buffer);
    if (!HostW)
        return STATUS_INVALID_PARAMETER;

    std::wstring TargetName(HostW, HostUs->Length / sizeof(wchar_t));
    uint64_t BaseTargetUc = DeviceTracker::FindOrCreateSystemDeviceByName(TargetName);
    if (!BaseTargetUc) {
        Logger::Log("{YEL}\tIoAttachDevice: target %ls not found{RESET}\n", TargetName.c_str());
        return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
    }

    return h_IoAttachDeviceToDeviceStackSafe(SourceDevice, (_DEVICE_OBJECT*)BaseTargetUc, AttachedDevice);
}

void h_IoDetachDevice(_DEVICE_OBJECT* TargetDevice) {
    uint64_t LowerUc = (uint64_t)TargetDevice;
    _DEVICE_OBJECT* LowerHost = nullptr;
    if (!IsValidGuestDeviceObject(LowerUc, LowerHost))
        return;

    std::lock_guard<std::mutex> Guard(gDevStackMu);
    uint64_t UpperUc = (uint64_t)LowerHost->AttachedDevice;
    LowerHost->AttachedDevice = nullptr;
    if (UpperUc) {
        _DEVICE_OBJECT* UpperHost = nullptr;
        IsValidGuestDeviceObject(UpperUc, UpperHost);
        SetLowerAttachmentLocked(UpperUc, UpperHost, 0ULL);
    }
    Logger::Log("{CYN}\tIoDetachDevice: lower=0x%llx detached upper=0x%llx{RESET}\n", LowerUc, UpperUc);
}

PVOID h_IoGetLowerDeviceObject(_DEVICE_OBJECT* DeviceObject) {
    uint64_t DevUc = (uint64_t)DeviceObject;
    _DEVICE_OBJECT* HostDev = nullptr;
    if (!IsValidGuestDeviceObject(DevUc, HostDev))
        return nullptr;

    uint64_t LowerUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        LowerUc = GetLowerAttachmentLocked(DevUc, HostDev);
        _DEVICE_OBJECT* LowerHost = nullptr;
        if (!IsValidGuestDeviceObject(LowerUc, LowerHost))
            LowerUc = 0;
    }
    if (LowerUc) {
        IoReferenceDeviceIfValid(LowerUc);
    }
    return (PVOID)LowerUc;
}

PVOID h_IoGetDeviceAttachmentBaseRef(_DEVICE_OBJECT* DeviceObject) {
    uint64_t CurUc = (uint64_t)DeviceObject;
    _DEVICE_OBJECT* CurHost = nullptr;
    if (!IsValidGuestDeviceObject(CurUc, CurHost))
        return nullptr;

    uint64_t BaseUc = CurUc;
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        for (int Hop = 0; Hop < 32; ++Hop) {
            _DEVICE_OBJECT* WalkHost = nullptr;
            if (!IsValidGuestDeviceObject(BaseUc, WalkHost))
                break;
            uint64_t LowerUc = GetLowerAttachmentLocked(BaseUc, WalkHost);
            _DEVICE_OBJECT* LowerHost = nullptr;
            if (!LowerUc || LowerUc == BaseUc || !IsValidGuestDeviceObject(LowerUc, LowerHost))
                break;
            BaseUc = LowerUc;
        }
    }
    IoReferenceDeviceIfValid(BaseUc);
    return (PVOID)BaseUc;
}

void IoDetachOnDeviceDelete(uint64_t DeletingDevUc) {
    if (!DeletingDevUc)
        return;
    std::lock_guard<std::mutex> Guard(gDevStackMu);
    gShutdownDevices.erase(
        std::remove(gShutdownDevices.begin(), gShutdownDevices.end(), DeletingDevUc),
        gShutdownDevices.end());

    _DEVICE_OBJECT* DelHost = nullptr;
    IsValidGuestDeviceObject(DeletingDevUc, DelHost);
    uint64_t LowerUc = GetLowerAttachmentLocked(DeletingDevUc, DelHost);
    uint64_t UpperUc = DelHost ? (uint64_t)DelHost->AttachedDevice : 0ULL;

    if (LowerUc) {
        _DEVICE_OBJECT* LowerHost = nullptr;
        if (IsValidGuestDeviceObject(LowerUc, LowerHost) && (uint64_t)LowerHost->AttachedDevice == DeletingDevUc) {
            LowerHost->AttachedDevice = (_DEVICE_OBJECT*)UpperUc;
        }
    }
    if (UpperUc) {
        _DEVICE_OBJECT* UpperHost = nullptr;
        IsValidGuestDeviceObject(UpperUc, UpperHost);
        SetLowerAttachmentLocked(UpperUc, UpperHost, LowerUc);
        if (LowerUc) {
            PropagateStackSizesUpwardLocked(LowerUc);
        }
    }
    SetLowerAttachmentLocked(DeletingDevUc, DelHost, 0ULL);
    if (DelHost) {
        DelHost->AttachedDevice = nullptr;
    }
}

NTSTATUS h_IoRegisterShutdownNotification(_DEVICE_OBJECT* DeviceObject) {
    uint64_t DevUc = (uint64_t)DeviceObject;
    _DEVICE_OBJECT* HostDev = nullptr;
    if (!IsValidGuestDeviceObject(DevUc, HostDev))
        return STATUS_INVALID_PARAMETER;

    HostDev->Flags |= 0x00000800u; // DO_SHUTDOWN_REGISTERED
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        if (std::find(gShutdownDevices.begin(), gShutdownDevices.end(), DevUc) == gShutdownDevices.end()) {
            gShutdownDevices.push_back(DevUc);
        }
    }
    KevlarTelemetry::RecordCallback("ShutdownNotify", DevUc, 0, "registered");
    Logger::Log("{GRN}\tIoRegisterShutdownNotification: DevObj=0x%llx{RESET}\n", DevUc);
    return STATUS_SUCCESS;
}

void h_IoUnregisterShutdownNotification(_DEVICE_OBJECT* DeviceObject) {
    uint64_t DevUc = (uint64_t)DeviceObject;
    _DEVICE_OBJECT* HostDev = nullptr;
    if (IsValidGuestDeviceObject(DevUc, HostDev)) {
        HostDev->Flags &= ~0x00000800u;
    }
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        gShutdownDevices.erase(
            std::remove(gShutdownDevices.begin(), gShutdownDevices.end(), DevUc),
            gShutdownDevices.end());
    }
    Logger::Log("{CYN}\tIoUnregisterShutdownNotification: DevObj=0x%llx{RESET}\n", DevUc);
}

uint32_t IoDispatchRegisteredShutdownNotifications() {
    ExFireNamedSystemCallback(L"\\callback\\powerstate", (PVOID)3ULL /*PO_CB_SYSTEM_STATE_LOCK*/, (PVOID)0ULL);
    std::vector<uint64_t> Targets;
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        if (gShutdownDevices.empty())
            return 0;
        Targets.assign(gShutdownDevices.rbegin(), gShutdownDevices.rend()); // LIFO order per Windows IoShutdownSystem
        gShutdownDevices.clear();
    }

    uint32_t Dispatched = 0;
    for (uint64_t DevUc : Targets) {
        _DEVICE_OBJECT* HostDev = nullptr;
        if (!IsValidGuestDeviceObject(DevUc, HostDev))
            continue;
        HostDev->Flags &= ~0x00000800u;
        Logger::Log("{CYN}\tDispatching IRP_MJ_SHUTDOWN (0x10) to registered DevObj=0x%llx...{RESET}\n", DevUc);
        auto Res = IoManager::DispatchShutdown(DevUc);
        KevlarTelemetry::RecordCallback("IRP_MJ_SHUTDOWN", DevUc, (uint64_t)(uint32_t)Res.Status, "executed");
        Dispatched++;
    }
    return Dispatched;
}

void IoExportShutdownSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gDevStackMu);
    for (uint64_t DevUc : gShutdownDevices) {
        char Buf[96] = {};
        snprintf(Buf, sizeof(Buf), "shutdown\t0x%llx\n", (unsigned long long)DevUc);
        Out << Buf;
    }
}

void IoImportShutdownSnapshotRow(uint64_t DevUc) {
    if (!DevUc)
        return;
    std::lock_guard<std::mutex> Guard(gDevStackMu);
    if (std::find(gShutdownDevices.begin(), gShutdownDevices.end(), DevUc) == gShutdownDevices.end()) {
        gShutdownDevices.push_back(DevUc);
    }
}

void IoResetDeviceStackAndShutdownState() {
    {
        std::lock_guard<std::mutex> Guard(gDevStackMu);
        gAttachedToMap.clear();
        gShutdownDevices.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gSecIrpMu);
        gSecondaryIrps.clear();
    }
    IoResetCancelAndCompletionState();
    IoResetCsqAndReinitState();
}

NTSTATUS h_IoValidateDeviceIoControlAccess(void* Irp, ULONG RequiredAccess) {
    // Windows NT IoValidateDeviceIoControlAccess requires RequiredAccess to contain only FILE_READ_ACCESS (1) / FILE_WRITE_ACCESS (2)
    if (!Irp || (RequiredAccess & ~0x3u) != 0 || (RequiredAccess & 0x3u) == 0)
        return STATUS_INVALID_PARAMETER;

    auto* HostIrp = (_IRP*)UnicornMem::UcToHost((uint64_t)Irp);
    if (!HostIrp)
        return STATUS_INVALID_PARAMETER;

    uint64_t SlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation;
    auto* Sp = SlotUc ? (_IO_STACK_LOCATION*)UnicornMem::UcToHost(SlotUc) : nullptr;
    if (!Sp || (Sp->MajorFunction != 0x0Eu /*IRP_MJ_DEVICE_CONTROL*/ && Sp->MajorFunction != 0x0Du /*IRP_MJ_FILE_SYSTEM_CONTROL*/))
        return STATUS_INVALID_PARAMETER;

    ULONG GrantedBits = (ULONG)(Sp->Flags & 0x3u);
    if (Sp->FileObject) {
        if (const auto* HostFo = (const _FILE_OBJECT*)UnicornMem::UcToHost((uint64_t)Sp->FileObject)) {
            ULONG FoBits = (HostFo->ReadAccess ? 0x1u : 0u) | (HostFo->WriteAccess ? 0x2u : 0u);
            if (GrantedBits != 0)
                GrantedBits &= FoBits;
            else
                GrantedBits = FoBits;
        }
    } else if (GrantedBits == 0 && HostIrp->RequestorMode == 0) {
        GrantedBits = 0x3u;
    }

    if ((GrantedBits & RequiredAccess) != RequiredAccess) {
        Logger::Log("{YEL}\tIoValidateDeviceIoControlAccess: IRP=0x%llx req=0x%x granted=0x%x -> ACCESS_DENIED{RESET}\n",
            (uint64_t)Irp, RequiredAccess, GrantedBits);
        return (NTSTATUS)0xC0000022L; // STATUS_ACCESS_DENIED
    }

    Logger::Log("{GRY}\tIoValidateDeviceIoControlAccess: IRP=0x%llx req=0x%x granted=0x%x -> SUCCESS{RESET}\n",
        (uint64_t)Irp, RequiredAccess, GrantedBits);
    return STATUS_SUCCESS;
}

PVOID h_IoBuildDeviceIoControlRequest(
    ULONG IoControlCode,
    _DEVICE_OBJECT* DeviceObject,
    PVOID InputBuffer,
    ULONG InputBufferLength,
    PVOID OutputBuffer,
    ULONG OutputBufferLength,
    BOOLEAN InternalDeviceIoControl,
    _KEVENT* Event,
    void* IoStatusBlock)
{
    _DEVICE_OBJECT* HostDev = nullptr;
    if (!IsValidGuestDeviceObject((uint64_t)DeviceObject, HostDev))
        return nullptr;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return nullptr;

    CCHAR Slots = (HostDev->StackSize > 0) ? HostDev->StackSize : 1;
    uint64_t IrpUc = (uint64_t)h_IoAllocateIrp(Slots, FALSE);
    auto* HostIrp = IrpUc ? (_IRP*)UnicornMem::UcToHost(IrpUc) : nullptr;
    if (!IrpUc || !HostIrp)
        return nullptr;

    uint64_t NextSlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation - sizeof(_IO_STACK_LOCATION);
    auto* NextSp = (_IO_STACK_LOCATION*)UnicornMem::UcToHost(NextSlotUc);
    if (!NextSp) {
        h_IoFreeIrp((PVOID)IrpUc);
        return nullptr;
    }

    HostIrp->UserIosb = (_IO_STATUS_BLOCK*)IoStatusBlock;
    HostIrp->UserEvent = Event;
    HostIrp->RequestorMode = 0; // KernelMode
    HostIrp->Tail.Overlay.Thread = (_ETHREAD*)UnicornThread::GetCurrentEthreadUc();

    NextSp->MajorFunction = InternalDeviceIoControl ? 0x0Fu /*IRP_MJ_INTERNAL_DEVICE_CONTROL*/ : 0x0Eu /*IRP_MJ_DEVICE_CONTROL*/;
    NextSp->Flags = 0x03u; // Kernel-built request grants read & write access
    NextSp->DeviceObject = DeviceObject;
    NextSp->Parameters.DeviceIoControl.IoControlCode = IoControlCode;
    NextSp->Parameters.DeviceIoControl.InputBufferLength = InputBufferLength;
    NextSp->Parameters.DeviceIoControl.OutputBufferLength = OutputBufferLength;

    SecondaryIrpMeta Meta{};
    Meta.AutoFreeIrpOnComplete = true;

    const ULONG Method = IoControlCode & 3u;
    switch (Method) {
    case 0: { // METHOD_BUFFERED
        const ULONG BufLen = (InputBufferLength > OutputBufferLength) ? InputBufferLength : OutputBufferLength;
        if (BufLen > 0) {
            uint64_t SysBufUc = UnicornMem::AllocatePoolWithTag(Uc, BufLen, 'bBSI');
            void* SysHost = SysBufUc ? UnicornMem::UcToHost(SysBufUc) : nullptr;
            if (!SysBufUc || !SysHost) {
                h_IoFreeIrp((PVOID)IrpUc);
                return nullptr;
            }
            memset(SysHost, 0, BufLen);
            if (InputBuffer && InputBufferLength > 0) {
                if (const void* SrcHost = UnicornMem::UcToHost((uint64_t)InputBuffer))
                    memcpy(SysHost, SrcHost, InputBufferLength);
                else
                    uc_mem_read(Uc, (uint64_t)InputBuffer, SysHost, InputBufferLength);
            }
            HostIrp->AssociatedIrp.SystemBuffer = (PVOID)SysBufUc;
            HostIrp->Flags = 0x10u | 0x20u; // IRP_BUFFERED_IO | IRP_DEALLOCATE_BUFFER
            Meta.OwnedSystemBufferUc = SysBufUc;
            if (OutputBuffer && OutputBufferLength > 0) {
                HostIrp->UserBuffer = OutputBuffer;
                HostIrp->Flags |= 0x40u; // IRP_INPUT_OPERATION
                Meta.HasOutputBound = true;
                Meta.MaxOutputBytes = OutputBufferLength;
            }
        }
        break;
    }
    case 1:
    case 2: { // METHOD_IN_DIRECT / METHOD_OUT_DIRECT
        if (InputBuffer && InputBufferLength > 0) {
            uint64_t SysBufUc = UnicornMem::AllocatePoolWithTag(Uc, InputBufferLength, 'bDSI');
            void* SysHost = SysBufUc ? UnicornMem::UcToHost(SysBufUc) : nullptr;
            if (!SysBufUc || !SysHost) {
                h_IoFreeIrp((PVOID)IrpUc);
                return nullptr;
            }
            if (const void* SrcHost = UnicornMem::UcToHost((uint64_t)InputBuffer))
                memcpy(SysHost, SrcHost, InputBufferLength);
            else
                uc_mem_read(Uc, (uint64_t)InputBuffer, SysHost, InputBufferLength);
            HostIrp->AssociatedIrp.SystemBuffer = (PVOID)SysBufUc;
            HostIrp->Flags = 0x10u | 0x20u;
            Meta.OwnedSystemBufferUc = SysBufUc;
        }
        if (OutputBuffer && OutputBufferLength > 0) {
            PMDL Mdl = h_IoAllocateMdl(OutputBuffer, OutputBufferLength, FALSE, FALSE, (_IRP*)IrpUc);
            if (!Mdl) {
                if (Meta.OwnedSystemBufferUc && UnicornMem::IsTracked(Meta.OwnedSystemBufferUc)) {
                    UnicornMem::FreePool(Uc, Meta.OwnedSystemBufferUc);
                }
                h_IoFreeIrp((PVOID)IrpUc);
                return nullptr;
            }
            h_MmBuildMdlForNonPagedPool(Mdl);
            HostIrp->MdlAddress = Mdl;
            Meta.OwnedMdlUc = (uint64_t)Mdl;
        }
        break;
    }
    case 3: // METHOD_NEITHER
    default:
        NextSp->Parameters.DeviceIoControl.Type3InputBuffer = InputBuffer;
        HostIrp->UserBuffer = OutputBuffer;
        break;
    }

    {
        std::lock_guard<std::mutex> Guard(gSecIrpMu);
        gSecondaryIrps[IrpUc] = Meta;
    }

    Logger::Log("{CYN}\tIoBuildDeviceIoControlRequest: IOCTL=0x%08x Dev=0x%llx In=%u Out=%u Internal=%u -> IRP=0x%llx{RESET}\n",
        IoControlCode, (uint64_t)DeviceObject, InputBufferLength, OutputBufferLength, (unsigned)InternalDeviceIoControl, IrpUc);
    return (PVOID)IrpUc;
}

PVOID h_IoBuildSynchronousFsdRequest(
    ULONG MajorFunction,
    _DEVICE_OBJECT* DeviceObject,
    PVOID Buffer,
    ULONG Length,
    PLARGE_INTEGER StartingOffset,
    _KEVENT* Event,
    void* IoStatusBlock)
{
    return BuildFsdRequestCommon(MajorFunction, DeviceObject, Buffer, Length, StartingOffset, Event, IoStatusBlock, true);
}

PVOID h_IoBuildAsynchronousFsdRequest(
    ULONG MajorFunction,
    _DEVICE_OBJECT* DeviceObject,
    PVOID Buffer,
    ULONG Length,
    PLARGE_INTEGER StartingOffset,
    void* IoStatusBlock)
{
    return BuildFsdRequestCommon(MajorFunction, DeviceObject, Buffer, Length, StartingOffset, nullptr, IoStatusBlock, false);
}

bool IoFinalizeSecondaryIrpOnComplete(uint64_t IrpUcAddr, _IRP* HostIrp, size_t* OutMaxUserCopyBytes) {
    if (OutMaxUserCopyBytes) {
        std::lock_guard<std::mutex> Guard(gSecIrpMu);
        auto It = gSecondaryIrps.find(IrpUcAddr);
        if (It != gSecondaryIrps.end()) {
            It->second.OutputFlushed = true;
            if (It->second.HasOutputBound) {
                *OutMaxUserCopyBytes = It->second.MaxOutputBytes;
            }
        }
        return It != gSecondaryIrps.end();
    }

    SecondaryIrpMeta Meta{};
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gSecIrpMu);
        auto It = gSecondaryIrps.find(IrpUcAddr);
        if (It != gSecondaryIrps.end()) {
            Meta = It->second;
            Found = true;
            if (Meta.AutoFreeIrpOnComplete) {
                gSecondaryIrps.erase(It);
            } else {
                // Keep OwnedMdlUc valid on Irp->MdlAddress until caller runs IoFreeMdl/IoFreeIrp.
                It->second.OwnedSystemBufferUc = 0;
                It->second.OutputFlushed = true;
                Meta.OwnedMdlUc = 0;
            }
        }
    }
    if (!Found)
        return false;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Meta.AutoFreeIrpOnComplete && HostIrp && Meta.OwnedSystemBufferUc &&
        (uint64_t)HostIrp->AssociatedIrp.SystemBuffer == Meta.OwnedSystemBufferUc) {
        HostIrp->AssociatedIrp.SystemBuffer = nullptr;
    }
    if (HostIrp && Meta.OwnedMdlUc && (uint64_t)HostIrp->MdlAddress == Meta.OwnedMdlUc) {
        HostIrp->MdlAddress = nullptr;
    }
    FreeSecondaryIrpResources(Uc, Meta);
    if (Meta.AutoFreeIrpOnComplete && UnicornMem::IsTracked(IrpUcAddr)) {
        IoPurgeCompletionOverridesForIrp(IrpUcAddr, HostIrp ? HostIrp->Size : 0x200u);
        UnicornMem::FreePool(Uc, IrpUcAddr);
    }
    return Meta.AutoFreeIrpOnComplete;
}

void IoUntrackSecondaryIrpOnFree(uint64_t IrpUcAddr) {
    SecondaryIrpMeta Meta{};
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gSecIrpMu);
        auto It = gSecondaryIrps.find(IrpUcAddr);
        if (It != gSecondaryIrps.end()) {
            Meta = It->second;
            gSecondaryIrps.erase(It);
            Found = true;
        }
    }
    if (!Found)
        return;

    auto* HostIrp = (_IRP*)UnicornMem::UcToHost(IrpUcAddr);
    if (!Meta.AutoFreeIrpOnComplete && !Meta.OutputFlushed && HostIrp) {
        const bool IsNtError = (((uint32_t)HostIrp->IoStatus.Status) >> 30) == 3u;
        if (!IsNtError && (HostIrp->Flags & 0x10u) && (HostIrp->Flags & 0x40u) && HostIrp->IoStatus.Information > 0) {
            void* SysBuf = UcPtr(HostIrp->AssociatedIrp.SystemBuffer);
            void* UserBuf = UcPtr(HostIrp->UserBuffer);
            if (SysBuf && UserBuf && SysBuf != UserBuf) {
                size_t CopyLen = (size_t)HostIrp->IoStatus.Information;
                if (Meta.HasOutputBound && CopyLen > Meta.MaxOutputBytes)
                    CopyLen = Meta.MaxOutputBytes;
                if (CopyLen > 0)
                    memcpy(UserBuf, SysBuf, CopyLen);
            }
        }
        if (HostIrp->UserIosb) {
            if (auto* HostIosb = UcPtr(HostIrp->UserIosb)) {
                HostIosb->Status = HostIrp->IoStatus.Status;
                HostIosb->Information = HostIrp->IoStatus.Information;
            }
        }
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Meta.OwnedMdlUc && !UnicornMem::IsTracked(Meta.OwnedMdlUc)) {
        Meta.OwnedMdlUc = 0; // Caller already invoked IoFreeMdl(Irp->MdlAddress)
    }
    FreeSecondaryIrpResources(Uc, Meta);
}
