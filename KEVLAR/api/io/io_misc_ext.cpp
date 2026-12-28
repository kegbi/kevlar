#include "include/common.h"
#include "api/io/io_misc_ext.h"
#include "api/io/io_device.h"
#include "api/ps/ps_process.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr NTSTATUS kStatusSharingViolation = (NTSTATUS)0xC0000043L;
constexpr NTSTATUS kStatusNotSupported = (NTSTATUS)0xC00000BBL;
constexpr NTSTATUS kStatusNoMoreEntries = (NTSTATUS)0x8000001AL;

// Leaf mutex: never held across pool alloc/free, guest memory I/O, or guest callbacks.
std::mutex gIoMiscMu;
uint64_t gNextInterruptObj = 0x494E544F00000001ULL;
uint64_t gNextContainerReg = 0x434E545200000001ULL;
uint64_t gNextBootCb = 0x424F4F5400000001ULL;

struct TimerEntry { uint64_t Routine; uint64_t Context; bool Running; };
std::unordered_map<uint64_t, TimerEntry> gIoTimers;
std::unordered_set<uint64_t> gInterrupts;
std::unordered_set<uint64_t> gContainerRegs;
std::unordered_set<uint64_t> gBootCbs;
std::unordered_set<uint64_t> gLastChanceShutdownDevs;
std::unordered_set<uint64_t> gIgnoreSharingFos;
std::unordered_set<uint64_t> gRemoteOriginFos;
std::unordered_map<uint64_t, uint32_t> gIrpPriority;
std::unordered_map<uint64_t, uint32_t> gKeepAliveCount;
std::unordered_map<uint64_t, GUID> gThreadActivityId;
std::unordered_map<uint64_t, BOOLEAN> gThreadHardErrorMode;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

uint64_t CurrentThreadKey() {
    uc_engine* Uc = CurrentUc();
    return (uint64_t)(uintptr_t)Uc;
}

// ---------- Stack / IRP / Thread / Symlink ----------

BOOLEAN h_IoWithinStackLimits(ULONG_PTR RegionStart, SIZE_T RegionSize) {
    if (RegionSize == 0) return TRUE;
    if (RegionStart > (~(ULONG_PTR)0 - RegionSize)) return FALSE;
    uint64_t Sp = 0;
    if (uc_engine* Uc = CurrentUc()) {
        uc_reg_read(Uc, UC_X86_REG_RSP, &Sp);
    }
    uint64_t Lo = (Sp > 0x4000ULL) ? (Sp - 0x4000ULL) : 0ULL;
    uint64_t Hi = Sp + 0x20000ULL;
    if (RegionStart >= STACK_BASE_UC && RegionStart + RegionSize <= STACK_BASE_UC + STACK_SIZE_UC)
        return TRUE;
    return (RegionStart >= Lo && RegionStart + RegionSize <= Hi) ? TRUE : FALSE;
}

PVOID h_IoGetInitialStack() {
    return (PVOID)(STACK_BASE_UC + STACK_SIZE_UC);
}

BOOLEAN h_IoForwardIrpSynchronously(PVOID DeviceObject, PVOID Irp) {
    if (!DeviceObject || !Irp) return FALSE;
    h_IofCallDriver((_DEVICE_OBJECT*)DeviceObject, Irp);
    return TRUE;
}

NTSTATUS h_IoCreateSystemThread(
    PVOID IoObject,
    PHANDLE ThreadHandle,
    ULONG DesiredAccess,
    OBJECT_ATTRIBUTES* ObjectAttributes,
    HANDLE ProcessHandle,
    PVOID ClientId,
    PVOID StartRoutine,
    PVOID StartContext) {
    (void)IoObject;
    return h_PsCreateSystemThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, ClientId, StartRoutine, StartContext);
}

NTSTATUS h_IoCreateUnprotectedSymbolicLink(PUNICODE_STRING SymbolicLinkName, PUNICODE_STRING DeviceName) {
    return h_IoCreateSymbolicLink(SymbolicLinkName, DeviceName);
}

void h_IoCancelFileOpen(PVOID DeviceObject, PVOID FileObject) {
    (void)DeviceObject;
    (void)FileObject;
}

PVOID h_IoMakeAssociatedIrp(PVOID Irp, CCHAR StackSize) {
    (void)Irp;
    PVOID NewIrp = h_IoAllocateIrp(StackSize > 0 ? StackSize : (CCHAR)1, FALSE);
    if (NewIrp) {
        if (uc_engine* Uc = CurrentUc()) {
            uint64_t MasterVa = (uint64_t)Irp;
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)NewIrp + 0x18u, &MasterVa, sizeof(MasterVa));
        }
    }
    return NewIrp;
}

BOOLEAN h_IoIsValidIrpStatus(NTSTATUS Status) {
    return (Status == (NTSTATUS)0x00000103L /* STATUS_PENDING */ || Status == STATUS_SUCCESS || Status < 0 || Status > 0) ? TRUE : FALSE;
}

void h_IoSetMasterIrpStatus(PVOID MasterIrp, NTSTATUS Status) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !MasterIrp) return;
    // IO_STATUS_BLOCK.Status is at offset 0x30 in x64 _IRP
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)MasterIrp + 0x30u, &Status, sizeof(Status));
}

ULONG h_IoGetIoPriorityHint(PVOID Irp) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    auto It = gIrpPriority.find((uint64_t)Irp);
    return (It != gIrpPriority.end()) ? It->second : 2u; // IoPriorityNormal
}

NTSTATUS h_IoSetIoPriorityHint(PVOID Irp, ULONG PriorityHint) {
    if (!Irp || PriorityHint > 4u) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gIrpPriority[(uint64_t)Irp] = PriorityHint;
    return STATUS_SUCCESS;
}

// ---------- Activity IDs ----------

void h_IoClearActivityIdThread(PVOID OriginalId) {
    (void)OriginalId;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gThreadActivityId.erase(CurrentThreadKey());
}

NTSTATUS h_IoPropagateActivityIdToThread(PVOID Irp, LPGUID PropagatedId, PVOID* OriginalId) {
    (void)Irp;
    uc_engine* Uc = CurrentUc();
    if (PropagatedId && Uc) {
        GUID G{};
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)PropagatedId, &G, sizeof(G))) {
            std::lock_guard<std::mutex> Lk(gIoMiscMu);
            gThreadActivityId[CurrentThreadKey()] = G;
        }
    }
    if (OriginalId && Uc) {
        uint64_t Z = 0;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)OriginalId, &Z, sizeof(Z));
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoTransferActivityId(LPCGUID ActivityId, LPCGUID RelatedActivityId) {
    (void)ActivityId; (void)RelatedActivityId;
    return STATUS_SUCCESS;
}

// ---------- Device Queue StartPacket / Timers ----------

void h_IoStartPacket(PVOID DeviceObject, PVOID Irp, PULONG Key, PVOID CancelFunction) {
    (void)DeviceObject; (void)Irp; (void)Key; (void)CancelFunction;
}

void h_IoStartNextPacket(PVOID DeviceObject, BOOLEAN Cancelable) {
    (void)DeviceObject; (void)Cancelable;
}

void h_IoStartNextPacketByKey(PVOID DeviceObject, BOOLEAN Cancelable, ULONG Key) {
    (void)DeviceObject; (void)Cancelable; (void)Key;
}

NTSTATUS h_IoInitializeTimer(PVOID DeviceObject, PVOID TimerRoutine, PVOID Context) {
    if (!DeviceObject || !TimerRoutine) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gIoTimers[(uint64_t)DeviceObject] = { (uint64_t)TimerRoutine, (uint64_t)Context, false };
    return STATUS_SUCCESS;
}

void h_IoStartTimer(PVOID DeviceObject) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    auto It = gIoTimers.find((uint64_t)DeviceObject);
    if (It != gIoTimers.end()) It->second.Running = true;
}

void h_IoStopTimer(PVOID DeviceObject) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    auto It = gIoTimers.find((uint64_t)DeviceObject);
    if (It != gIoTimers.end()) It->second.Running = false;
}

// ---------- Interrupts ----------

NTSTATUS h_IoConnectInterrupt(PVOID* InterruptObject, PVOID ServiceRoutine, PVOID ServiceContext, PVOID SpinLock, ULONG Vector, UCHAR Irql, UCHAR SynchronizeIrql, ULONG InterruptMode, BOOLEAN ShareVector, ULONG_PTR ProcessorEnableMask, BOOLEAN FloatingSave) {
    (void)ServiceRoutine; (void)ServiceContext; (void)SpinLock; (void)Vector; (void)Irql;
    (void)SynchronizeIrql; (void)InterruptMode; (void)ShareVector; (void)ProcessorEnableMask; (void)FloatingSave;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !InterruptObject) return STATUS_INVALID_PARAMETER;
    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> G(gIoMiscMu);
        Handle = gNextInterruptObj++;
        gInterrupts.insert(Handle);
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)InterruptObject, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> G(gIoMiscMu);
        gInterrupts.erase(Handle);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoConnectInterruptEx(PVOID Parameters) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !Parameters) return STATUS_INVALID_PARAMETER;
    uint32_t Version = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Parameters, &Version, sizeof(Version)))
        return STATUS_INVALID_PARAMETER;
    uint64_t OutPtrAddr = 0;
    if (Version == 1u || Version == 2u || Version == 3u) {
        UnicornMem::ReadGuestBytes(Uc, (uint64_t)Parameters + 0x10u, &OutPtrAddr, sizeof(OutPtrAddr));
    }
    if (OutPtrAddr) {
        uint64_t Handle = 0;
        {
            std::lock_guard<std::mutex> G(gIoMiscMu);
            Handle = gNextInterruptObj++;
            gInterrupts.insert(Handle);
        }
        UnicornMem::WriteGuestBytes(Uc, OutPtrAddr, &Handle, sizeof(Handle));
    }
    return STATUS_SUCCESS;
}

void h_IoDisconnectInterrupt(PVOID InterruptObject) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gInterrupts.erase((uint64_t)InterruptObject);
}

BOOLEAN h_IoGetAffinityInterrupt(PVOID InterruptObject, PVOID GroupAffinity) {
    (void)InterruptObject;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !GroupAffinity) return FALSE;
    uint8_t Ga[16] = {};
    uint64_t Mask = 1ULL;
    memcpy(Ga, &Mask, sizeof(Mask));
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)GroupAffinity, Ga, sizeof(Ga)) ? TRUE : FALSE;
}

void h_IoReportInterruptActive(PVOID Parameters) { (void)Parameters; }
void h_IoReportInterruptInactive(PVOID Parameters) { (void)Parameters; }

// ---------- Share Access (WDK SHARE_ACCESS layout: 7 ULONGs = 28 bytes) ----------

struct GuestShareAccess {
    ULONG OpenCount;
    ULONG Readers;
    ULONG Writers;
    ULONG Deleters;
    ULONG SharedRead;
    ULONG SharedWrite;
    ULONG SharedDelete;
};

void h_IoSetShareAccess(ACCESS_MASK DesiredAccess, ULONG DesiredShareAccess, PVOID FileObject, PVOID ShareAccess) {
    (void)FileObject;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !ShareAccess) return;
    GuestShareAccess Sa{};
    const bool R = (DesiredAccess & (FILE_READ_DATA | FILE_EXECUTE)) != 0;
    const bool W = (DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
    const bool D = (DesiredAccess & DELETE) != 0;
    if (R || W || D) {
        Sa.OpenCount = 1u;
        Sa.Readers = R ? 1u : 0u;
        Sa.Writers = W ? 1u : 0u;
        Sa.Deleters = D ? 1u : 0u;
        Sa.SharedRead = (DesiredShareAccess & FILE_SHARE_READ) ? 1u : 0u;
        Sa.SharedWrite = (DesiredShareAccess & FILE_SHARE_WRITE) ? 1u : 0u;
        Sa.SharedDelete = (DesiredShareAccess & FILE_SHARE_DELETE) ? 1u : 0u;
    }
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa));
}

void h_IoSetShareAccessEx(ACCESS_MASK DesiredAccess, ULONG DesiredShareAccess, PVOID FileObject, PVOID ShareAccess, PBOOLEAN WritePermission) {
    h_IoSetShareAccess(DesiredAccess, DesiredShareAccess, FileObject, ShareAccess);
    uc_engine* Uc = CurrentUc();
    if (WritePermission && Uc) {
        BOOLEAN T = TRUE;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)WritePermission, &T, sizeof(T));
    }
}

NTSTATUS h_IoCheckShareAccess(ACCESS_MASK DesiredAccess, ULONG DesiredShareAccess, PVOID FileObject, PVOID ShareAccess, BOOLEAN Update) {
    (void)FileObject;
    uc_engine* Uc = CurrentUc();
    GuestShareAccess Sa{};
    if (!Uc || !ShareAccess || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa)))
        return STATUS_INVALID_PARAMETER;
    const bool R = (DesiredAccess & (FILE_READ_DATA | FILE_EXECUTE)) != 0;
    const bool W = (DesiredAccess & (FILE_WRITE_DATA | FILE_APPEND_DATA)) != 0;
    const bool D = (DesiredAccess & DELETE) != 0;
    const bool Sr = (DesiredShareAccess & FILE_SHARE_READ) != 0;
    const bool Sw = (DesiredShareAccess & FILE_SHARE_WRITE) != 0;
    const bool Sd = (DesiredShareAccess & FILE_SHARE_DELETE) != 0;
    if ((R && Sa.SharedRead < Sa.OpenCount) || (W && Sa.SharedWrite < Sa.OpenCount) || (D && Sa.SharedDelete < Sa.OpenCount) ||
        (Sa.Readers > 0 && !Sr) || (Sa.Writers > 0 && !Sw) || (Sa.Deleters > 0 && !Sd)) {
        return kStatusSharingViolation;
    }
    if (Update && (R || W || D)) {
        Sa.OpenCount++;
        if (R) Sa.Readers++;
        if (W) Sa.Writers++;
        if (D) Sa.Deleters++;
        if (Sr) Sa.SharedRead++;
        if (Sw) Sa.SharedWrite++;
        if (Sd) Sa.SharedDelete++;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa));
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoCheckShareAccessEx(ACCESS_MASK DesiredAccess, ULONG DesiredShareAccess, PVOID FileObject, PVOID ShareAccess, BOOLEAN Update, PBOOLEAN WritePermission) {
    NTSTATUS St = h_IoCheckShareAccess(DesiredAccess, DesiredShareAccess, FileObject, ShareAccess, Update);
    uc_engine* Uc = CurrentUc();
    if (WritePermission && Uc && St == STATUS_SUCCESS) {
        BOOLEAN T = TRUE;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)WritePermission, &T, sizeof(T));
    }
    return St;
}

void h_IoUpdateShareAccess(PVOID FileObject, PVOID ShareAccess) {
    (void)FileObject;
    uc_engine* Uc = CurrentUc();
    GuestShareAccess Sa{};
    if (!Uc || !ShareAccess || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa)))
        return;
    Sa.OpenCount++;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa));
}

void h_IoRemoveShareAccess(PVOID FileObject, PVOID ShareAccess) {
    (void)FileObject;
    uc_engine* Uc = CurrentUc();
    GuestShareAccess Sa{};
    if (!Uc || !ShareAccess || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa)))
        return;
    if (Sa.OpenCount > 0) Sa.OpenCount--;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)ShareAccess, &Sa, sizeof(Sa));
}

BOOLEAN h_IoIsFileObjectIgnoringSharing(PVOID FileObject) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    return gIgnoreSharingFos.count((uint64_t)FileObject) ? TRUE : FALSE;
}

NTSTATUS h_IoSetFileObjectIgnoreSharing(PVOID FileObject) {
    if (!FileObject) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gIgnoreSharingFos.insert((uint64_t)FileObject);
    return STATUS_SUCCESS;
}

BOOLEAN h_IoIsFileOriginRemote(PVOID FileObject) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    return gRemoteOriginFos.count((uint64_t)FileObject) ? TRUE : FALSE;
}

NTSTATUS h_IoSetFileOrigin(PVOID FileObject, BOOLEAN Remote) {
    if (!FileObject) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    if (Remote) gRemoteOriginFos.insert((uint64_t)FileObject);
    else gRemoteOriginFos.erase((uint64_t)FileObject);
    return STATUS_SUCCESS;
}

PVOID h_IoGetOplockKeyContext(PVOID FileObject) { (void)FileObject; return nullptr; }
PVOID h_IoGetOplockKeyContextEx(PVOID FileObject, ULONG KeyType) { (void)FileObject; (void)KeyType; return nullptr; }
PVOID h_IoGetTransactionParameterBlock(PVOID FileObject) { (void)FileObject; return nullptr; }

// ---------- KeepAlive, NUMA, Container, Boot, Notifications, HardError, Disk ----------

NTSTATUS h_IoIncrementKeepAliveCount(PVOID FileObject, PVOID Process) {
    (void)Process;
    if (!FileObject) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gKeepAliveCount[(uint64_t)FileObject]++;
    return STATUS_SUCCESS;
}

NTSTATUS h_IoDecrementKeepAliveCount(PVOID FileObject, PVOID Process) {
    (void)Process;
    if (!FileObject) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    auto It = gKeepAliveCount.find((uint64_t)FileObject);
    if (It != gKeepAliveCount.end() && It->second > 0) It->second--;
    return STATUS_SUCCESS;
}

NTSTATUS h_IoGetDeviceNumaNode(PVOID Pdo, PUSHORT NodeNumber) {
    (void)Pdo;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !NodeNumber) return STATUS_INVALID_PARAMETER;
    USHORT Node = 0;
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)NodeNumber, &Node, sizeof(Node))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_IoGetContainerInformation(ULONG InformationClass, PVOID ContainerObject, PVOID Buffer, ULONG Length) {
    (void)InformationClass; (void)ContainerObject; (void)Buffer; (void)Length;
    return kStatusNotSupported;
}

NTSTATUS h_IoRegisterContainerNotification(ULONG NotificationClass, PVOID CallbackFunction, PVOID NotificationInformation, ULONG NotificationInformationLength, PVOID* CallbackRegistration) {
    (void)NotificationClass; (void)CallbackFunction; (void)NotificationInformation; (void)NotificationInformationLength;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !CallbackRegistration) return STATUS_INVALID_PARAMETER;
    uint64_t H = 0;
    { std::lock_guard<std::mutex> G(gIoMiscMu); H = gNextContainerReg++; gContainerRegs.insert(H); }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)CallbackRegistration, &H, sizeof(H))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

void h_IoUnregisterContainerNotification(PVOID CallbackRegistration) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gContainerRegs.erase((uint64_t)CallbackRegistration);
}

PVOID h_IoRegisterBootDriverCallback(PVOID CallbackFunction, PVOID CallbackContext) {
    (void)CallbackFunction; (void)CallbackContext;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    uint64_t H = gNextBootCb++;
    gBootCbs.insert(H);
    return (PVOID)H;
}

void h_IoUnregisterBootDriverCallback(PVOID CallbackHandle) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gBootCbs.erase((uint64_t)CallbackHandle);
}

NTSTATUS h_IoRegisterLastChanceShutdownNotification(PVOID DeviceObject) {
    if (!DeviceObject) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gLastChanceShutdownDevs.insert((uint64_t)DeviceObject);
    return STATUS_SUCCESS;
}

void h_IoRequestDeviceEject(PVOID PhysicalDeviceObject) { (void)PhysicalDeviceObject; }

NTSTATUS h_IoReportDetectedDevice(PVOID DriverObject, ULONG LegacyBusType, ULONG BusNumber, ULONG SlotNumber, PVOID ResourceList, PVOID DeviceResources, BOOLEAN ResourceAssigned, PVOID* DeviceObject) {
    (void)DriverObject; (void)LegacyBusType; (void)BusNumber; (void)SlotNumber;
    (void)ResourceList; (void)DeviceResources; (void)ResourceAssigned; (void)DeviceObject;
    return kStatusNotSupported;
}

NTSTATUS h_IoReportResourceForDetection(PVOID DriverObject, PVOID DriverList, ULONG DriverListSize, PVOID DeviceObject, PVOID DeviceList, ULONG DeviceListSize, PBOOLEAN ConflictDetected) {
    (void)DriverObject; (void)DriverList; (void)DriverListSize; (void)DeviceObject; (void)DeviceList; (void)DeviceListSize;
    uc_engine* Uc = CurrentUc();
    if (ConflictDetected && Uc) { BOOLEAN F = FALSE; UnicornMem::WriteGuestBytes(Uc, (uint64_t)ConflictDetected, &F, sizeof(F)); }
    return STATUS_SUCCESS;
}

NTSTATUS h_IoReportRootDevice(PVOID DriverObject) { (void)DriverObject; return STATUS_SUCCESS; }
NTSTATUS h_IoReportTargetDeviceChange(PVOID PhysicalDeviceObject, PVOID NotificationStructure) { (void)PhysicalDeviceObject; (void)NotificationStructure; return STATUS_SUCCESS; }
NTSTATUS h_IoReportTargetDeviceChangeAsynchronous(PVOID PhysicalDeviceObject, PVOID NotificationStructure, PVOID Callback, PVOID Context) { (void)PhysicalDeviceObject; (void)NotificationStructure; (void)Callback; (void)Context; return STATUS_SUCCESS; }

void h_IoRaiseHardError(PVOID Irp, PVOID Vpb, PVOID RealDeviceObject) { (void)Irp; (void)Vpb; (void)RealDeviceObject; }
BOOLEAN h_IoRaiseInformationalHardError(NTSTATUS ErrorStatus, PUNICODE_STRING String, PVOID Thread) { (void)ErrorStatus; (void)String; (void)Thread; return TRUE; }
void h_IoSetHardErrorOrVerifyDevice(PVOID Irp, PVOID DeviceObject) { (void)Irp; (void)DeviceObject; }

BOOLEAN h_IoSetThreadHardErrorMode(BOOLEAN EnableHardErrors) {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    uint64_t Key = CurrentThreadKey();
    BOOLEAN Prev = TRUE;
    auto It = gThreadHardErrorMode.find(Key);
    if (It != gThreadHardErrorMode.end()) Prev = It->second;
    gThreadHardErrorMode[Key] = EnableHardErrors;
    return Prev;
}

NTSTATUS h_IoGetBootDiskInformation(PVOID BootDiskInformation, ULONG Size) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !BootDiskInformation || Size < 24u) return STATUS_INVALID_PARAMETER;
    uint8_t Buf[24] = {};
    // Leave zeroed deterministic offline boot disk info (signature 0x4B45564C)
    uint32_t Sig = 0x4B45564Cu;
    memcpy(Buf + 0x10u, &Sig, sizeof(Sig));
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)BootDiskInformation, Buf, sizeof(Buf))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_IoCreateDisk(PVOID DeviceObject, PVOID Disk) { (void)DeviceObject; (void)Disk; return kStatusNotSupported; }
NTSTATUS h_IoReadDiskSignature(PVOID DeviceObject, ULONG BytesPerSector, PVOID Signature) {
    (void)DeviceObject; (void)BytesPerSector;
    uc_engine* Uc = CurrentUc();
    if (!Uc || !Signature) return STATUS_INVALID_PARAMETER;
    uint8_t Zero[24] = {};
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)Signature, Zero, sizeof(Zero));
    return kStatusNoMoreEntries;
}
NTSTATUS h_IoSetSystemPartition(PUNICODE_STRING VolumeNameString) { (void)VolumeNameString; return kStatusNotSupported; }
NTSTATUS h_IoVerifyPartitionTable(PVOID DeviceObject, BOOLEAN FixErrors) { (void)DeviceObject; (void)FixErrors; return STATUS_SUCCESS; }
void h_HalExamineMBR(PVOID DeviceObject, ULONG SectorSize, ULONG MBRTypeIdentifier, PVOID* Buffer) {
    (void)DeviceObject; (void)SectorSize; (void)MBRTypeIdentifier;
    uc_engine* Uc = CurrentUc();
    if (Buffer && Uc) { uint64_t Z = 0; UnicornMem::WriteGuestBytes(Uc, (uint64_t)Buffer, &Z, sizeof(Z)); }
}
BOOLEAN h_FsRtlIsTotalDeviceFailure(NTSTATUS Status) {
    return (Status == (NTSTATUS)0xC000000EL || Status == (NTSTATUS)0xC0000185L) ? TRUE : FALSE;
}

NTSTATUS h_IoEnumerateDeviceObjectList(
    PVOID DriverObject,
    PVOID* DeviceObjectList,
    ULONG DeviceObjectListSize,
    PULONG ActualNumberDeviceObjects) {
    if (!DriverObject || !ActualNumberDeviceObjects) {
        return STATUS_INVALID_PARAMETER;
    }
    auto* HostActual = UcPtr(ActualNumberDeviceObjects);
    if (!HostActual) {
        return STATUS_INVALID_PARAMETER;
    }
    const uint64_t TargetDrvUc = (uint64_t)DriverObject;
    std::vector<uint64_t> Matching;
    {
        std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
        for (const auto& Dev : DeviceTracker::Devices) {
            if (!Dev.UcAddr) continue;
            auto* HostDev = (_DEVICE_OBJECT*)UnicornMem::UcToHost(Dev.UcAddr);
            if (!HostDev) continue;
            if ((uint64_t)HostDev->DriverObject == TargetDrvUc) {
                Matching.push_back(Dev.UcAddr);
            }
        }
    }
    *HostActual = (ULONG)Matching.size();
    const ULONG Capacity = DeviceObjectListSize / (ULONG)sizeof(uint64_t);
    if (!Matching.empty() && (!DeviceObjectList || Capacity < Matching.size())) {
        return (NTSTATUS)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
    }
    if (!Matching.empty()) {
        auto* HostList = (uint64_t*)UcPtr((uint8_t*)DeviceObjectList);
        if (!HostList) {
            return STATUS_INVALID_PARAMETER;
        }
        for (size_t I = 0; I < Matching.size(); ++I) {
            HostList[I] = Matching[I];
            if (auto* HostDev = (_DEVICE_OBJECT*)UnicornMem::UcToHost(Matching[I])) {
                HostDev->ReferenceCount++;
            }
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_FsRtlQueryKernelEaFile(
    PVOID FileObject,
    PVOID ReturnedEaData,
    ULONG Length,
    BOOLEAN ReturnSingleEntry,
    PVOID EaList,
    ULONG EaListLength,
    PULONG EaIndex,
    BOOLEAN RestartScan,
    PULONG LengthReturned) {
    (void)FileObject; (void)ReturnedEaData; (void)Length; (void)ReturnSingleEntry;
    (void)EaList; (void)EaListLength; (void)EaIndex; (void)RestartScan;
    if (LengthReturned) {
        if (auto* HostLen = UcPtr(LengthReturned))
            *HostLen = 0;
    }
    return (NTSTATUS)0xC0000052L; // STATUS_NO_EAS_ON_FILE
}

NTSTATUS h_FsRtlSetKernelEaFile(PVOID FileObject, PVOID EaBuffer, ULONG Length) {
    (void)FileObject; (void)EaBuffer; (void)Length;
    return STATUS_SUCCESS;
}

} // namespace

namespace IoMiscExt {

void RegisterExports() {
    Provider::AddFuncImpl("IoWithinStackLimits", h_IoWithinStackLimits);
    Provider::AddFuncImpl("IoGetInitialStack", h_IoGetInitialStack);
    Provider::AddFuncImpl("IoForwardIrpSynchronously", h_IoForwardIrpSynchronously);
    Provider::AddFuncImpl("IoCreateSystemThread", h_IoCreateSystemThread);
    Provider::AddFuncImpl("IoCreateUnprotectedSymbolicLink", h_IoCreateUnprotectedSymbolicLink);
    Provider::AddFuncImpl("IoCancelFileOpen", h_IoCancelFileOpen);
    Provider::AddFuncImpl("IoMakeAssociatedIrp", h_IoMakeAssociatedIrp);
    Provider::AddFuncImpl("IoIsValidIrpStatus", h_IoIsValidIrpStatus);
    Provider::AddFuncImpl("IoSetMasterIrpStatus", h_IoSetMasterIrpStatus);
    Provider::AddFuncImpl("IoGetIoPriorityHint", h_IoGetIoPriorityHint);
    Provider::AddFuncImpl("IoSetIoPriorityHint", h_IoSetIoPriorityHint);
    Provider::AddFuncImpl("IoClearActivityIdThread", h_IoClearActivityIdThread);
    Provider::AddFuncImpl("IoPropagateActivityIdToThread", h_IoPropagateActivityIdToThread);
    Provider::AddFuncImpl("IoTransferActivityId", h_IoTransferActivityId);
    Provider::AddFuncImpl("IoStartPacket", h_IoStartPacket);
    Provider::AddFuncImpl("IoStartNextPacket", h_IoStartNextPacket);
    Provider::AddFuncImpl("IoStartNextPacketByKey", h_IoStartNextPacketByKey);
    Provider::AddFuncImpl("IoInitializeTimer", h_IoInitializeTimer);
    Provider::AddFuncImpl("IoStartTimer", h_IoStartTimer);
    Provider::AddFuncImpl("IoStopTimer", h_IoStopTimer);
    Provider::AddFuncImpl("IoConnectInterrupt", h_IoConnectInterrupt);
    Provider::AddFuncImpl("IoConnectInterruptEx", h_IoConnectInterruptEx);
    Provider::AddFuncImpl("IoDisconnectInterrupt", h_IoDisconnectInterrupt);
    Provider::AddFuncImpl("IoGetAffinityInterrupt", h_IoGetAffinityInterrupt);
    Provider::AddFuncImpl("IoReportInterruptActive", h_IoReportInterruptActive);
    Provider::AddFuncImpl("IoReportInterruptInactive", h_IoReportInterruptInactive);
    Provider::AddFuncImpl("IoSetShareAccess", h_IoSetShareAccess);
    Provider::AddFuncImpl("IoSetShareAccessEx", h_IoSetShareAccessEx);
    Provider::AddFuncImpl("IoCheckShareAccess", h_IoCheckShareAccess);
    Provider::AddFuncImpl("IoCheckShareAccessEx", h_IoCheckShareAccessEx);
    Provider::AddFuncImpl("IoUpdateShareAccess", h_IoUpdateShareAccess);
    Provider::AddFuncImpl("IoRemoveShareAccess", h_IoRemoveShareAccess);
    Provider::AddFuncImpl("IoIsFileObjectIgnoringSharing", h_IoIsFileObjectIgnoringSharing);
    Provider::AddFuncImpl("IoSetFileObjectIgnoreSharing", h_IoSetFileObjectIgnoreSharing);
    Provider::AddFuncImpl("IoIsFileOriginRemote", h_IoIsFileOriginRemote);
    Provider::AddFuncImpl("IoSetFileOrigin", h_IoSetFileOrigin);
    Provider::AddFuncImpl("IoGetOplockKeyContext", h_IoGetOplockKeyContext);
    Provider::AddFuncImpl("IoGetOplockKeyContextEx", h_IoGetOplockKeyContextEx);
    Provider::AddFuncImpl("IoGetTransactionParameterBlock", h_IoGetTransactionParameterBlock);
    Provider::AddFuncImpl("IoIncrementKeepAliveCount", h_IoIncrementKeepAliveCount);
    Provider::AddFuncImpl("IoDecrementKeepAliveCount", h_IoDecrementKeepAliveCount);
    Provider::AddFuncImpl("IoGetDeviceNumaNode", h_IoGetDeviceNumaNode);
    Provider::AddFuncImpl("IoGetContainerInformation", h_IoGetContainerInformation);
    Provider::AddFuncImpl("IoRegisterContainerNotification", h_IoRegisterContainerNotification);
    Provider::AddFuncImpl("IoUnregisterContainerNotification", h_IoUnregisterContainerNotification);
    Provider::AddFuncImpl("IoRegisterBootDriverCallback", h_IoRegisterBootDriverCallback);
    Provider::AddFuncImpl("IoUnregisterBootDriverCallback", h_IoUnregisterBootDriverCallback);
    Provider::AddFuncImpl("IoRegisterLastChanceShutdownNotification", h_IoRegisterLastChanceShutdownNotification);
    Provider::AddFuncImpl("IoRequestDeviceEject", h_IoRequestDeviceEject);
    Provider::AddFuncImpl("IoReportDetectedDevice", h_IoReportDetectedDevice);
    Provider::AddFuncImpl("IoReportResourceForDetection", h_IoReportResourceForDetection);
    Provider::AddFuncImpl("IoReportRootDevice", h_IoReportRootDevice);
    Provider::AddFuncImpl("IoReportTargetDeviceChange", h_IoReportTargetDeviceChange);
    Provider::AddFuncImpl("IoReportTargetDeviceChangeAsynchronous", h_IoReportTargetDeviceChangeAsynchronous);
    Provider::AddFuncImpl("IoRaiseHardError", h_IoRaiseHardError);
    Provider::AddFuncImpl("IoRaiseInformationalHardError", h_IoRaiseInformationalHardError);
    Provider::AddFuncImpl("IoSetHardErrorOrVerifyDevice", h_IoSetHardErrorOrVerifyDevice);
    Provider::AddFuncImpl("IoSetThreadHardErrorMode", h_IoSetThreadHardErrorMode);
    Provider::AddFuncImpl("IoGetBootDiskInformation", h_IoGetBootDiskInformation);
    Provider::AddFuncImpl("IoCreateDisk", h_IoCreateDisk);
    Provider::AddFuncImpl("IoReadDiskSignature", h_IoReadDiskSignature);
    Provider::AddFuncImpl("IoSetSystemPartition", h_IoSetSystemPartition);
    Provider::AddFuncImpl("IoVerifyPartitionTable", h_IoVerifyPartitionTable);
    Provider::AddFuncImpl("HalExamineMBR", h_HalExamineMBR);
    Provider::AddFuncImpl("IoEnumerateDeviceObjectList", h_IoEnumerateDeviceObjectList);
    Provider::AddFuncImpl("FsRtlIsTotalDeviceFailure", h_FsRtlIsTotalDeviceFailure);
    Provider::AddFuncImpl("FsRtlQueryKernelEaFile", h_FsRtlQueryKernelEaFile);
    Provider::AddFuncImpl("FsRtlSetKernelEaFile", h_FsRtlSetKernelEaFile);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gIoMiscMu);
    gNextInterruptObj = 0x494E544F00000001ULL;
    gNextContainerReg = 0x434E545200000001ULL;
    gNextBootCb = 0x424F4F5400000001ULL;
    gIoTimers.clear();
    gInterrupts.clear();
    gContainerRegs.clear();
    gBootCbs.clear();
    gLastChanceShutdownDevs.clear();
    gIgnoreSharingFos.clear();
    gRemoteOriginFos.clear();
    gIrpPriority.clear();
    gKeepAliveCount.clear();
    gThreadActivityId.clear();
    gThreadHardErrorMode.clear();
}

} // namespace IoMiscExt
