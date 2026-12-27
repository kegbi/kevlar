#include "include/common.h"
#include "io_device.h"
#include "api/ob/ob_object.h"
#include "core/process/unicorn_threading.h"
#include <deque>
#include <mutex>
#include <unordered_map>

namespace {

#pragma pack(push, 8)
struct KevlarDeviceQueue {
    SHORT Type;                  // +0x00 (= 0x14 DeviceQueueObject)
    SHORT Size;                  // +0x02 (= 0x28)
    ULONG Pad0;                  // +0x04
    LIST_ENTRY DeviceListHead;   // +0x08 (+0x08 Flink, +0x10 Blink)
    uint64_t Lock;               // +0x18
    union {
        BOOLEAN Busy;
        uint64_t BusyWord;       // +0x20
    };
};
static_assert(sizeof(KevlarDeviceQueue) == 0x28, "x64 _KDEVICE_QUEUE must be 0x28 bytes");

struct KevlarDeviceQueueEntry {
    LIST_ENTRY DeviceListEntry;  // +0x00
    ULONG SortKey;               // +0x10
    BOOLEAN Inserted;            // +0x14
    UCHAR Pad[3];
};
static_assert(sizeof(KevlarDeviceQueueEntry) == 0x18, "x64 _KDEVICE_QUEUE_ENTRY must be 0x18 bytes");

struct KevlarControllerObject {
    SHORT Type;                        // +0x00 (= IO_TYPE_CONTROLLER = 2)
    SHORT Size;                        // +0x02
    ULONG Pad0;                        // +0x04
    uint64_t ControllerExtensionUc;    // +0x08
    KevlarDeviceQueue DeviceWaitQueue; // +0x10..+0x37
    ULONG Spare1;                      // +0x38
    ULONG Pad1;                        // +0x3C
    LARGE_INTEGER Spare2;              // +0x40
};
static_assert(sizeof(KevlarControllerObject) == 0x48, "x64 _CONTROLLER_OBJECT must be 0x48 bytes");
#pragma pack(pop)

struct ControllerExecutionWaiter {
    uint64_t DeviceObjectUc = 0;
    uint64_t ExecutionRoutineUc = 0;
    uint64_t ContextUc = 0;
};

struct ControllerTrackEntry {
    int32_t RefCount = 1;
    std::deque<ControllerExecutionWaiter> PendingWaiters;
};

std::mutex gCtrlMu;
std::unordered_map<uint64_t, ControllerTrackEntry> gControllers;

uc_engine* GetActiveControllerEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

BOOLEAN InsertByKeyDeviceQueueLocked(uint64_t QUc, KevlarDeviceQueue* HostQ, uint64_t EntUc, KevlarDeviceQueueEntry* HostEnt, ULONG SortKey) {
    HostEnt->SortKey = SortKey;
    if (!HostQ->Busy) {
        HostQ->Busy = TRUE;
        HostEnt->Inserted = FALSE;
        return FALSE;
    }

    const uint64_t HeadUc = QUc + offsetof(KevlarDeviceQueue, DeviceListHead);
    uint64_t InsertBeforeUc = HeadUc;
    uint64_t CurUc = (uint64_t)HostQ->DeviceListHead.Flink;
    for (int Steps = 0; CurUc && CurUc != HeadUc && Steps < 1024; ++Steps) {
        const auto* CurEnt = (const KevlarDeviceQueueEntry*)UnicornMem::UcToHost(CurUc);
        if (!CurEnt)
            break;
        if (SortKey < CurEnt->SortKey) {
            InsertBeforeUc = CurUc;
            break;
        }
        CurUc = (uint64_t)CurEnt->DeviceListEntry.Flink;
    }

    LIST_ENTRY* BeforeHost = (InsertBeforeUc == HeadUc)
        ? &HostQ->DeviceListHead
        : (LIST_ENTRY*)UnicornMem::UcToHost(InsertBeforeUc);
    const uint64_t PrevUc = BeforeHost ? (uint64_t)BeforeHost->Blink : HeadUc;
    LIST_ENTRY* PrevHost = (PrevUc == HeadUc)
        ? &HostQ->DeviceListHead
        : (LIST_ENTRY*)UnicornMem::UcToHost(PrevUc);
    if (!BeforeHost || !PrevHost) {
        HostEnt->Inserted = FALSE;
        return FALSE;
    }

    HostEnt->DeviceListEntry.Flink = (PLIST_ENTRY)InsertBeforeUc;
    HostEnt->DeviceListEntry.Blink = (PLIST_ENTRY)PrevUc;
    PrevHost->Flink = (PLIST_ENTRY)EntUc;
    BeforeHost->Blink = (PLIST_ENTRY)EntUc;
    HostEnt->Inserted = TRUE;
    return TRUE;
}

} // namespace

void h_KeInitializeDeviceQueue(PVOID DeviceQueue) {
    if (!DeviceQueue)
        return;
    auto* HostQ = (KevlarDeviceQueue*)UnicornMem::UcToHost((uint64_t)DeviceQueue);
    if (!HostQ)
        return;
    memset(HostQ, 0, sizeof(*HostQ));
    HostQ->Type = 0x14; // DeviceQueueObject
    HostQ->Size = (SHORT)sizeof(KevlarDeviceQueue);
    const uint64_t HeadUc = (uint64_t)DeviceQueue + offsetof(KevlarDeviceQueue, DeviceListHead);
    HostQ->DeviceListHead.Flink = (PLIST_ENTRY)HeadUc;
    HostQ->DeviceListHead.Blink = (PLIST_ENTRY)HeadUc;
    HostQ->Busy = FALSE;
}

BOOLEAN h_KeInsertByKeyDeviceQueue(PVOID DeviceQueue, PVOID DeviceQueueEntry, ULONG SortKey) {
    if (!DeviceQueue || !DeviceQueueEntry)
        return FALSE;
    const uint64_t QUc = (uint64_t)DeviceQueue;
    const uint64_t EntUc = (uint64_t)DeviceQueueEntry;
    auto* HostQ = (KevlarDeviceQueue*)UnicornMem::UcToHost(QUc);
    auto* HostEnt = (KevlarDeviceQueueEntry*)UnicornMem::UcToHost(EntUc);
    if (!HostQ || !HostEnt)
        return FALSE;

    std::lock_guard<std::mutex> Guard(gCtrlMu);
    return InsertByKeyDeviceQueueLocked(QUc, HostQ, EntUc, HostEnt, SortKey);
}

BOOLEAN h_KeInsertDeviceQueue(PVOID DeviceQueue, PVOID DeviceQueueEntry) {
    return h_KeInsertByKeyDeviceQueue(DeviceQueue, DeviceQueueEntry, 0u);
}

PVOID h_KeRemoveDeviceQueue(PVOID DeviceQueue) {
    if (!DeviceQueue)
        return nullptr;
    const uint64_t QUc = (uint64_t)DeviceQueue;
    auto* HostQ = (KevlarDeviceQueue*)UnicornMem::UcToHost(QUc);
    if (!HostQ)
        return nullptr;

    std::lock_guard<std::mutex> Guard(gCtrlMu);
    const uint64_t HeadUc = QUc + offsetof(KevlarDeviceQueue, DeviceListHead);
    const uint64_t FirstUc = (uint64_t)HostQ->DeviceListHead.Flink;
    if (!FirstUc || FirstUc == HeadUc) {
        HostQ->Busy = FALSE;
        return nullptr;
    }

    auto* FirstEnt = (KevlarDeviceQueueEntry*)UnicornMem::UcToHost(FirstUc);
    if (!FirstEnt) {
        HostQ->Busy = FALSE;
        return nullptr;
    }
    const uint64_t NextUc = (uint64_t)FirstEnt->DeviceListEntry.Flink;
    HostQ->DeviceListHead.Flink = (PLIST_ENTRY)NextUc;
    if (NextUc == HeadUc) {
        HostQ->DeviceListHead.Blink = (PLIST_ENTRY)HeadUc;
    } else if (auto* NextHost = (LIST_ENTRY*)UnicornMem::UcToHost(NextUc)) {
        NextHost->Blink = (PLIST_ENTRY)HeadUc;
    }
    FirstEnt->DeviceListEntry.Flink = nullptr;
    FirstEnt->DeviceListEntry.Blink = nullptr;
    FirstEnt->Inserted = FALSE;
    return (PVOID)FirstUc;
}

PVOID h_KeRemoveByKeyDeviceQueue(PVOID DeviceQueue, ULONG SortKey) {
    if (!DeviceQueue)
        return nullptr;
    const uint64_t QUc = (uint64_t)DeviceQueue;
    auto* HostQ = (KevlarDeviceQueue*)UnicornMem::UcToHost(QUc);
    if (!HostQ)
        return nullptr;

    std::lock_guard<std::mutex> Guard(gCtrlMu);
    const uint64_t HeadUc = QUc + offsetof(KevlarDeviceQueue, DeviceListHead);
    const uint64_t FirstUc = (uint64_t)HostQ->DeviceListHead.Flink;
    if (!FirstUc || FirstUc == HeadUc) {
        HostQ->Busy = FALSE;
        return nullptr;
    }

    uint64_t TargetUc = FirstUc;
    uint64_t CurUc = FirstUc;
    for (int Steps = 0; CurUc && CurUc != HeadUc && Steps < 1024; ++Steps) {
        const auto* CurEnt = (const KevlarDeviceQueueEntry*)UnicornMem::UcToHost(CurUc);
        if (!CurEnt)
            break;
        if (CurEnt->SortKey >= SortKey) {
            TargetUc = CurUc;
            break;
        }
        CurUc = (uint64_t)CurEnt->DeviceListEntry.Flink;
    }

    auto* TargetEnt = (KevlarDeviceQueueEntry*)UnicornMem::UcToHost(TargetUc);
    if (!TargetEnt)
        return nullptr;
    const uint64_t PrevUc = (uint64_t)TargetEnt->DeviceListEntry.Blink;
    const uint64_t NextUc = (uint64_t)TargetEnt->DeviceListEntry.Flink;
    LIST_ENTRY* PrevHost = (PrevUc == HeadUc) ? &HostQ->DeviceListHead : (LIST_ENTRY*)UnicornMem::UcToHost(PrevUc);
    LIST_ENTRY* NextHost = (NextUc == HeadUc) ? &HostQ->DeviceListHead : (LIST_ENTRY*)UnicornMem::UcToHost(NextUc);
    if (PrevHost) PrevHost->Flink = (PLIST_ENTRY)NextUc;
    if (NextHost) NextHost->Blink = (PLIST_ENTRY)PrevUc;
    TargetEnt->DeviceListEntry.Flink = nullptr;
    TargetEnt->DeviceListEntry.Blink = nullptr;
    TargetEnt->Inserted = FALSE;
    return (PVOID)TargetUc;
}

PVOID h_KeRemoveByKeyDeviceQueueIfBusy(PVOID DeviceQueue, ULONG SortKey) {
    if (!DeviceQueue)
        return nullptr;
    const auto* HostQ = (const KevlarDeviceQueue*)UnicornMem::UcToHost((uint64_t)DeviceQueue);
    if (!HostQ)
        return nullptr;
    {
        std::lock_guard<std::mutex> Guard(gCtrlMu);
        if (!HostQ->Busy)
            return nullptr;
    }
    return h_KeRemoveByKeyDeviceQueue(DeviceQueue, SortKey);
}

BOOLEAN h_KeRemoveEntryDeviceQueue(PVOID DeviceQueue, PVOID DeviceQueueEntry) {
    if (!DeviceQueue || !DeviceQueueEntry)
        return FALSE;
    const uint64_t QUc = (uint64_t)DeviceQueue;
    auto* HostQ = (KevlarDeviceQueue*)UnicornMem::UcToHost(QUc);
    auto* HostEnt = (KevlarDeviceQueueEntry*)UnicornMem::UcToHost((uint64_t)DeviceQueueEntry);
    if (!HostQ || !HostEnt)
        return FALSE;

    std::lock_guard<std::mutex> Guard(gCtrlMu);
    if (!HostEnt->Inserted)
        return FALSE;
    const uint64_t HeadUc = QUc + offsetof(KevlarDeviceQueue, DeviceListHead);
    const uint64_t PrevUc = (uint64_t)HostEnt->DeviceListEntry.Blink;
    const uint64_t NextUc = (uint64_t)HostEnt->DeviceListEntry.Flink;
    LIST_ENTRY* PrevHost = (PrevUc == HeadUc) ? &HostQ->DeviceListHead : (LIST_ENTRY*)UnicornMem::UcToHost(PrevUc);
    LIST_ENTRY* NextHost = (NextUc == HeadUc) ? &HostQ->DeviceListHead : (LIST_ENTRY*)UnicornMem::UcToHost(NextUc);
    if (PrevHost) PrevHost->Flink = (PLIST_ENTRY)NextUc;
    if (NextHost) NextHost->Blink = (PLIST_ENTRY)PrevUc;
    HostEnt->DeviceListEntry.Flink = nullptr;
    HostEnt->DeviceListEntry.Blink = nullptr;
    HostEnt->Inserted = FALSE;
    return TRUE;
}

PVOID h_IoCreateController(ULONG Size) {
    auto* Uc = GetActiveControllerEngine();
    if (!Uc)
        return nullptr;
    const size_t TotalBytes = sizeof(KevlarControllerObject) + (size_t)Size;
    const uint64_t CtrlUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'oCoI');
    auto* HostCtrl = CtrlUc ? (KevlarControllerObject*)UnicornMem::UcToHost(CtrlUc) : nullptr;
    if (!CtrlUc || !HostCtrl)
        return nullptr;

    memset(HostCtrl, 0, TotalBytes);
    HostCtrl->Type = 2; // IO_TYPE_CONTROLLER
    HostCtrl->Size = (SHORT)((TotalBytes <= 0x7FFFu) ? TotalBytes : sizeof(KevlarControllerObject));
    HostCtrl->ControllerExtensionUc = (Size > 0) ? (CtrlUc + sizeof(KevlarControllerObject)) : 0ULL;
    h_KeInitializeDeviceQueue((PVOID)(CtrlUc + offsetof(KevlarControllerObject, DeviceWaitQueue)));

    {
        std::lock_guard<std::mutex> Guard(gCtrlMu);
        gControllers[CtrlUc] = ControllerTrackEntry{ 1, {} };
    }
    Logger::Log("{GRN}\tIoCreateController: extSize=%u -> 0x%llx{RESET}\n", Size, CtrlUc);
    return (PVOID)CtrlUc;
}

bool IoReferenceControllerIfValid(uint64_t ObjUc) {
    if (!ObjUc)
        return false;
    std::lock_guard<std::mutex> Guard(gCtrlMu);
    auto It = gControllers.find(ObjUc);
    if (It == gControllers.end())
        return false;
    It->second.RefCount++;
    return true;
}

bool IoDereferenceControllerIfValid(uint64_t ObjUc) {
    if (!ObjUc)
        return false;
    bool ShouldFree = false;
    {
        std::lock_guard<std::mutex> Guard(gCtrlMu);
        auto It = gControllers.find(ObjUc);
        if (It == gControllers.end())
            return false;
        if (--It->second.RefCount <= 0) {
            gControllers.erase(It);
            ShouldFree = true;
        }
    }
    if (ShouldFree) {
        if (auto* HostCtrl = (KevlarControllerObject*)UnicornMem::UcToHost(ObjUc)) {
            memset(HostCtrl, 0, sizeof(*HostCtrl));
        }
        if (UnicornMem::IsTracked(ObjUc)) {
            UnicornMem::FreePool(GetActiveControllerEngine(), ObjUc);
        }
    }
    return true;
}

void h_IoDeleteController(PVOID ControllerObject) {
    if (!ControllerObject)
        return;
    Logger::Log("{CYN}\tIoDeleteController: 0x%llx{RESET}\n", (uint64_t)ControllerObject);
    if (!IoDereferenceControllerIfValid((uint64_t)ControllerObject)) {
        h_ObfDereferenceObject(ControllerObject);
        if (UnicornMem::IsTracked((uint64_t)ControllerObject)) {
            UnicornMem::FreePool(GetActiveControllerEngine(), (uint64_t)ControllerObject);
        }
    }
}

void h_IoAllocateController(
    PVOID ControllerObject,
    _DEVICE_OBJECT* DeviceObject,
    PVOID ExecutionRoutine,
    PVOID Context)
{
    if (!ControllerObject || !DeviceObject || !ExecutionRoutine)
        return;
    const uint64_t CtrlUc = (uint64_t)ControllerObject;
    const uint64_t DevUc = (uint64_t)DeviceObject;
    const uint64_t QUc = CtrlUc + offsetof(KevlarControllerObject, DeviceWaitQueue);
    const uint64_t WaitEntryUc = DevUc + offsetof(_DEVICE_OBJECT, Queue);

    auto* HostDev = (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevUc);
    auto* HostQ = (KevlarDeviceQueue*)UnicornMem::UcToHost(QUc);
    auto* HostEnt = (KevlarDeviceQueueEntry*)UnicornMem::UcToHost(WaitEntryUc);
    if (!HostDev || !HostQ || !HostEnt)
        return;

    HostDev->Queue.Wcb.DeviceRoutine = (decltype(HostDev->Queue.Wcb.DeviceRoutine))ExecutionRoutine;
    HostDev->Queue.Wcb.DeviceContext = Context;
    HostDev->Queue.Wcb.CurrentIrp = HostDev->CurrentIrp;

    bool Queued = false;
    {
        std::lock_guard<std::mutex> Guard(gCtrlMu);
        Queued = (InsertByKeyDeviceQueueLocked(QUc, HostQ, WaitEntryUc, HostEnt, 0u) != FALSE);
        if (Queued) {
            gControllers[CtrlUc].PendingWaiters.push_back(
                ControllerExecutionWaiter{ DevUc, (uint64_t)ExecutionRoutine, (uint64_t)Context });
        }
    }

    if (!Queued) {
        const uint64_t CurIrpUc = (uint64_t)HostDev->CurrentIrp;
        uint64_t ActionRet = 1ULL; // KeepObject (1), DeallocateObject (2), DeallocateObjectKeepRegisters (3)
        if (UnicornEmu::InvokeGuestFunction(
                (uint64_t)ExecutionRoutine, DevUc, CurIrpUc, 0ULL, (uint64_t)Context, 4, &ActionRet, 2u /*DISPATCH_LEVEL*/)) {
            if ((uint32_t)ActionRet == 2u /*DeallocateObject*/ ||
                (uint32_t)ActionRet == 3u /*DeallocateObjectKeepRegisters*/) {
                h_IoFreeController(ControllerObject);
            }
        }
    }
}

void h_IoFreeController(PVOID ControllerObject) {
    if (!ControllerObject)
        return;
    const uint64_t CtrlUc = (uint64_t)ControllerObject;
    const uint64_t QUc = CtrlUc + offsetof(KevlarControllerObject, DeviceWaitQueue);

    for (int GuardSteps = 0; GuardSteps < 256; ++GuardSteps) {
        PVOID NextEntry = h_KeRemoveDeviceQueue((PVOID)QUc);
        if (!NextEntry)
            return;

        const uint64_t ExpectedDevUc = (uint64_t)NextEntry - offsetof(_DEVICE_OBJECT, Queue);
        ControllerExecutionWaiter Waiter{};
        bool FoundWaiter = false;
        {
            std::lock_guard<std::mutex> Guard(gCtrlMu);
            auto CIt = gControllers.find(CtrlUc);
            if (CIt != gControllers.end()) {
                for (auto WIt = CIt->second.PendingWaiters.begin(); WIt != CIt->second.PendingWaiters.end(); ++WIt) {
                    if (WIt->DeviceObjectUc == ExpectedDevUc) {
                        Waiter = *WIt;
                        CIt->second.PendingWaiters.erase(WIt);
                        FoundWaiter = true;
                        break;
                    }
                }
                if (!FoundWaiter && !CIt->second.PendingWaiters.empty()) {
                    Waiter = CIt->second.PendingWaiters.front();
                    CIt->second.PendingWaiters.pop_front();
                    FoundWaiter = true;
                }
            }
        }
        if (!FoundWaiter || !Waiter.ExecutionRoutineUc)
            return;

        const auto* HostDev = (const _DEVICE_OBJECT*)UnicornMem::UcToHost(Waiter.DeviceObjectUc);
        const uint64_t CurIrpUc = HostDev ? (uint64_t)HostDev->CurrentIrp : 0ULL;
        uint64_t ActionRet = 1ULL;
        if (!UnicornEmu::InvokeGuestFunction(
                Waiter.ExecutionRoutineUc, Waiter.DeviceObjectUc, CurIrpUc, 0ULL, Waiter.ContextUc,
                4, &ActionRet, 2u /*DISPATCH_LEVEL*/)) {
            return;
        }
        if ((uint32_t)ActionRet != 2u /*DeallocateObject*/ &&
            (uint32_t)ActionRet != 3u /*DeallocateObjectKeepRegisters*/) {
            return; // KeepObject: controller remains busy until next IoFreeController
        }
    }
}

void IoResetControllerState() {
    std::lock_guard<std::mutex> Guard(gCtrlMu);
    gControllers.clear();
}
