#include "include/common.h"
#include "io_device.h"
#include "core/process/unicorn_threading.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <deque>
#include <mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr ULONG kIoTypeCsqIrpContext = 1u;
constexpr ULONG kIoTypeCsq           = 2u;
constexpr ULONG kIoTypeCsqEx         = 3u;

#pragma pack(push, 8)
struct KevlarIoCsq {
    ULONG Type;                        // +0x00: IO_TYPE_CSQ (2) or IO_TYPE_CSQ_EX (3)
    ULONG Pad0;                        // +0x04
    uint64_t CsqInsertIrp;             // +0x08
    uint64_t CsqRemoveIrp;             // +0x10
    uint64_t CsqPeekNextIrp;           // +0x18
    uint64_t CsqAcquireLock;           // +0x20
    uint64_t CsqReleaseLock;           // +0x28
    uint64_t CsqCompleteCanceledIrp;   // +0x30
    uint64_t ReservePointer;           // +0x38
};
static_assert(sizeof(KevlarIoCsq) == 0x40, "x64 _IO_CSQ must be 0x40 bytes");

struct KevlarIoCsqIrpContext {
    ULONG Type;                        // +0x00: IO_TYPE_CSQ_IRP_CONTEXT (1)
    ULONG Pad0;                        // +0x04
    uint64_t Irp;                      // +0x08: PIRP
    uint64_t Csq;                      // +0x10: PIO_CSQ
};
static_assert(sizeof(KevlarIoCsqIrpContext) == 0x18, "x64 _IO_CSQ_IRP_CONTEXT must be 0x18 bytes");
#pragma pack(pop)

struct DriverReinitEntry {
    uint64_t DriverObjUc = 0;
    uint64_t RoutineUc = 0;
    uint64_t ContextUc = 0;
};

std::mutex gReinitMu;
std::deque<DriverReinitEntry> gBootReinitQueue;
std::deque<DriverReinitEntry> gDriverReinitQueue;
std::unordered_map<uint64_t, ULONG> gBootReinitCounts;
std::unordered_map<uint64_t, ULONG> gDriverReinitCounts;

std::mutex gPowerCbMu;
uint64_t gNextPowerRegHandle = 0x5057520000000001ULL;
std::unordered_set<uint64_t> gActivePowerHandles;

uc_engine* GetActiveIoCsqEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

struct ScopedCsqLock {
    uint64_t CsqUc = 0;
    KevlarIoCsq* HostCsq = nullptr;
    uint64_t IrqlSlotUc = 0;
    uint8_t OldIrql = 0;
    uint8_t LockedIrql = 0;
    bool Held = false;

    bool Acquire(uint64_t TargetCsqUc, KevlarIoCsq* TargetHostCsq) {
        CsqUc = TargetCsqUc;
        HostCsq = TargetHostCsq;
        if (!CsqUc || !HostCsq || !HostCsq->CsqAcquireLock || !HostCsq->CsqReleaseLock)
            return false;
        uc_engine* Uc = GetActiveIoCsqEngine();
        if (!Uc)
            return false;
        OldIrql = UnicornEmu::GetEngineIrql(Uc);
        LockedIrql = OldIrql;
        IrqlSlotUc = UnicornMem::AllocatePoolWithTag(Uc, 16, 'lQsC');
        auto* HostSlot = IrqlSlotUc ? (uint8_t*)UnicornMem::UcToHost(IrqlSlotUc) : nullptr;
        if (!IrqlSlotUc || !HostSlot)
            return false;
        memset(HostSlot, 0, 16);
        HostSlot[0] = OldIrql;

        uint8_t ExitIrql = OldIrql;
        bool Ok = UnicornEmu::InvokeGuestFunction(
            HostCsq->CsqAcquireLock,
            CsqUc,
            IrqlSlotUc,
            0, 0, 2,
            nullptr,
            OldIrql,
            0xFFFFFFFFu,
            0x40000ULL,
            0, 0,
            &ExitIrql);
        OldIrql = HostSlot[0];
        LockedIrql = ExitIrql;
        UnicornMem::FreePool(Uc, IrqlSlotUc);
        IrqlSlotUc = 0;
        Held = Ok;
        return Ok;
    }

    void Release() {
        if (!Held || !HostCsq || !HostCsq->CsqReleaseLock)
            return;
        Held = false;
        UnicornEmu::InvokeGuestFunction(
            HostCsq->CsqReleaseLock,
            CsqUc,
            (uint64_t)OldIrql,
            0, 0, 2,
            nullptr,
            LockedIrql);
    }

    ~ScopedCsqLock() {
        Release();
    }
};

void MarkIrpPendingCurrentSlot(_IRP* HostIrp) {
    if (!HostIrp)
        return;
    uint64_t SlotUc = (uint64_t)HostIrp->Tail.Overlay.CurrentStackLocation;
    if (auto* Sp = SlotUc ? (_IO_STACK_LOCATION*)UnicornMem::UcToHost(SlotUc) : nullptr) {
        Sp->Control |= 0x01u; // SL_PENDING_RETURNED
    }
}

bool ResolveCsqAndContextFromIrp(
    _IRP* HostIrp,
    uint64_t& OutCsqUc,
    KevlarIoCsq*& OutHostCsq,
    KevlarIoCsqIrpContext*& OutHostCtx)
{
    OutCsqUc = 0;
    OutHostCsq = nullptr;
    OutHostCtx = nullptr;
    if (!HostIrp)
        return false;
    uint64_t PtrUc = (uint64_t)HostIrp->Tail.Overlay.DriverContext[3];
    auto* RawBytes = PtrUc ? (uint8_t*)UnicornMem::UcToHost(PtrUc) : nullptr;
    if (!RawBytes)
        return false;
    ULONG TagType = *(const ULONG*)RawBytes;
    if (TagType == kIoTypeCsqIrpContext) {
        auto* Ctx = (KevlarIoCsqIrpContext*)RawBytes;
        OutHostCtx = Ctx;
        OutCsqUc = Ctx->Csq;
        OutHostCsq = OutCsqUc ? (KevlarIoCsq*)UnicornMem::UcToHost(OutCsqUc) : nullptr;
    } else if (TagType == kIoTypeCsq || TagType == kIoTypeCsqEx) {
        OutCsqUc = PtrUc;
        OutHostCsq = (KevlarIoCsq*)RawBytes;
    }
    return OutCsqUc != 0 && OutHostCsq != nullptr &&
           (OutHostCsq->Type == kIoTypeCsq || OutHostCsq->Type == kIoTypeCsqEx);
}

uint64_t NTAPI IopCsqCancelRoutineSentinel(uint64_t DevObjUc, uint64_t IrpUc) {
    (void)DevObjUc;
    auto* HostIrp = IrpUc ? (_IRP*)UnicornMem::UcToHost(IrpUc) : nullptr;
    if (!HostIrp)
        return 0;

    h_IoReleaseCancelSpinLock(HostIrp->CancelIrql);

    uint64_t CsqUc = 0;
    KevlarIoCsq* HostCsq = nullptr;
    KevlarIoCsqIrpContext* HostCtx = nullptr;
    if (!ResolveCsqAndContextFromIrp(HostIrp, CsqUc, HostCsq, HostCtx))
        return 0;

    ScopedCsqLock CsqGuard;
    if (!CsqGuard.Acquire(CsqUc, HostCsq))
        return 0;

    UnicornEmu::InvokeGuestFunction(
        HostCsq->CsqRemoveIrp, CsqUc, IrpUc, 0, 0, 2, nullptr, CsqGuard.LockedIrql);
    HostIrp->Tail.Overlay.DriverContext[3] = nullptr;
    if (HostCtx) {
        HostCtx->Irp = 0;
    }
    CsqGuard.Release();

    if (HostCsq->CsqCompleteCanceledIrp) {
        uint8_t CurIrql = UnicornEmu::GetEngineIrql(GetActiveIoCsqEngine());
        UnicornEmu::InvokeGuestFunction(
            HostCsq->CsqCompleteCanceledIrp, CsqUc, IrpUc, 0, 0, 2, nullptr, CurIrql);
    }
    return 0;
}

uint64_t GetIopCsqCancelSentinel() {
    static uint64_t sSentinel = 0;
    if (!sSentinel) {
        sSentinel = UnicornEmu::AllocateSentinel("IopCsqCancelRoutine", (PVOID)IopCsqCancelRoutineSentinel);
    }
    return sSentinel;
}

NTSTATUS InitializeCsqInternal(
    ULONG Type,
    PVOID Csq,
    PVOID InsertFn,
    PVOID RemoveFn,
    PVOID PeekFn,
    PVOID AcquireFn,
    PVOID ReleaseFn,
    PVOID CompleteCanceledFn)
{
    if (!Csq || !InsertFn || !RemoveFn || !PeekFn || !AcquireFn || !ReleaseFn || !CompleteCanceledFn)
        return STATUS_INVALID_PARAMETER;
    auto* HostCsq = (KevlarIoCsq*)UcPtr((KevlarIoCsq*)Csq);
    if (!HostCsq)
        return STATUS_INVALID_PARAMETER;
    memset(HostCsq, 0, sizeof(*HostCsq));
    HostCsq->Type = Type;
    HostCsq->CsqInsertIrp = (uint64_t)InsertFn;
    HostCsq->CsqRemoveIrp = (uint64_t)RemoveFn;
    HostCsq->CsqPeekNextIrp = (uint64_t)PeekFn;
    HostCsq->CsqAcquireLock = (uint64_t)AcquireFn;
    HostCsq->CsqReleaseLock = (uint64_t)ReleaseFn;
    HostCsq->CsqCompleteCanceledIrp = (uint64_t)CompleteCanceledFn;
    HostCsq->ReservePointer = 0;
    Logger::Log("{GRN}\tIoCsqInitialize%s: csq=%p{RESET}\n", (Type == kIoTypeCsqEx) ? "Ex" : "", Csq);
    return STATUS_SUCCESS;
}

} // namespace

NTSTATUS h_IoCsqInitialize(
    PVOID Csq,
    PVOID CsqInsertIrp,
    PVOID CsqRemoveIrp,
    PVOID CsqPeekNextIrp,
    PVOID CsqAcquireLock,
    PVOID CsqReleaseLock,
    PVOID CsqCompleteCanceledIrp)
{
    return InitializeCsqInternal(
        kIoTypeCsq, Csq, CsqInsertIrp, CsqRemoveIrp, CsqPeekNextIrp,
        CsqAcquireLock, CsqReleaseLock, CsqCompleteCanceledIrp);
}

NTSTATUS h_IoCsqInitializeEx(
    PVOID Csq,
    PVOID CsqInsertIrpEx,
    PVOID CsqRemoveIrp,
    PVOID CsqPeekNextIrp,
    PVOID CsqAcquireLock,
    PVOID CsqReleaseLock,
    PVOID CsqCompleteCanceledIrp)
{
    return InitializeCsqInternal(
        kIoTypeCsqEx, Csq, CsqInsertIrpEx, CsqRemoveIrp, CsqPeekNextIrp,
        CsqAcquireLock, CsqReleaseLock, CsqCompleteCanceledIrp);
}

void h_IoCsqInsertIrp(PVOID Csq, PVOID Irp, PVOID Context) {
    (void)h_IoCsqInsertIrpEx(Csq, Irp, Context, nullptr);
}

NTSTATUS h_IoCsqInsertIrpEx(PVOID Csq, PVOID Irp, PVOID Context, PVOID InsertContext) {
    if (!Csq || !Irp)
        return STATUS_INVALID_PARAMETER;
    const uint64_t CsqUc = (uint64_t)Csq;
    const uint64_t IrpUc = (uint64_t)Irp;
    auto* HostCsq = (KevlarIoCsq*)UnicornMem::UcToHost(CsqUc);
    auto* HostIrp = (_IRP*)UnicornMem::UcToHost(IrpUc);
    if (!HostCsq || !HostIrp || (HostCsq->Type != kIoTypeCsq && HostCsq->Type != kIoTypeCsqEx))
        return STATUS_INVALID_PARAMETER;

    KevlarIoCsqIrpContext* HostCtx = nullptr;
    if (Context) {
        HostCtx = (KevlarIoCsqIrpContext*)UnicornMem::UcToHost((uint64_t)Context);
        if (!HostCtx)
            return STATUS_INVALID_PARAMETER;
        memset(HostCtx, 0, sizeof(*HostCtx));
        HostCtx->Type = kIoTypeCsqIrpContext;
        HostCtx->Irp = IrpUc;
        HostCtx->Csq = CsqUc;
        HostIrp->Tail.Overlay.DriverContext[3] = Context;
    } else {
        HostIrp->Tail.Overlay.DriverContext[3] = Csq;
    }

    ScopedCsqLock CsqGuard;
    if (!CsqGuard.Acquire(CsqUc, HostCsq)) {
        HostIrp->Tail.Overlay.DriverContext[3] = nullptr;
        if (HostCtx) HostCtx->Irp = 0;
        return (NTSTATUS)0xC0000001L;
    }

    NTSTATUS InsertStatus = STATUS_SUCCESS;
    if (HostCsq->Type == kIoTypeCsq) {
        UnicornEmu::InvokeGuestFunction(
            HostCsq->CsqInsertIrp, CsqUc, IrpUc, 0, 0, 2, nullptr, CsqGuard.LockedIrql);
    } else {
        uint64_t RawRet = 0;
        if (!UnicornEmu::InvokeGuestFunction(
                HostCsq->CsqInsertIrp, CsqUc, IrpUc, (uint64_t)InsertContext, 0, 3, &RawRet, CsqGuard.LockedIrql)) {
            InsertStatus = (NTSTATUS)0xC0000001L;
        } else {
            InsertStatus = (NTSTATUS)(uint32_t)RawRet;
        }
        if (InsertStatus < 0) {
            HostIrp->Tail.Overlay.DriverContext[3] = nullptr;
            if (HostCtx) HostCtx->Irp = 0;
            CsqGuard.Release();
            return InsertStatus;
        }
    }

    MarkIrpPendingCurrentSlot(HostIrp);
    const uint64_t CancelSentinel = GetIopCsqCancelSentinel();
    _InterlockedExchange64(reinterpret_cast<volatile LONG64*>(&HostIrp->CancelRoutine), (LONG64)CancelSentinel);

    if (HostIrp->Cancel != 0) {
        const uint64_t PrevCancel = (uint64_t)_InterlockedExchange64(
            reinterpret_cast<volatile LONG64*>(&HostIrp->CancelRoutine), 0LL);
        if (PrevCancel != 0) {
            UnicornEmu::InvokeGuestFunction(
                HostCsq->CsqRemoveIrp, CsqUc, IrpUc, 0, 0, 2, nullptr, CsqGuard.LockedIrql);
            HostIrp->Tail.Overlay.DriverContext[3] = nullptr;
            if (HostCtx) HostCtx->Irp = 0;
            CsqGuard.Release();
            if (HostCsq->CsqCompleteCanceledIrp) {
                uint8_t CurIrql = UnicornEmu::GetEngineIrql(GetActiveIoCsqEngine());
                UnicornEmu::InvokeGuestFunction(
                    HostCsq->CsqCompleteCanceledIrp, CsqUc, IrpUc, 0, 0, 2, nullptr, CurIrql);
            }
            return STATUS_SUCCESS;
        }
    }

    CsqGuard.Release();
    return STATUS_SUCCESS;
}

PVOID h_IoCsqRemoveIrp(PVOID Csq, PVOID Context) {
    if (!Csq || !Context)
        return nullptr;
    const uint64_t CsqUc = (uint64_t)Csq;
    auto* HostCsq = (KevlarIoCsq*)UnicornMem::UcToHost(CsqUc);
    auto* HostCtx = (KevlarIoCsqIrpContext*)UnicornMem::UcToHost((uint64_t)Context);
    if (!HostCsq || !HostCtx ||
        (HostCsq->Type != kIoTypeCsq && HostCsq->Type != kIoTypeCsqEx) ||
        HostCtx->Type != kIoTypeCsqIrpContext ||
        (HostCtx->Csq != 0 && HostCtx->Csq != CsqUc)) {
        return nullptr;
    }

    ScopedCsqLock CsqGuard;
    if (!CsqGuard.Acquire(CsqUc, HostCsq))
        return nullptr;

    const uint64_t IrpUc = HostCtx->Irp;
    auto* HostIrp = IrpUc ? (_IRP*)UnicornMem::UcToHost(IrpUc) : nullptr;
    if (!IrpUc || !HostIrp) {
        CsqGuard.Release();
        return nullptr;
    }

    const uint64_t PrevCancel = (uint64_t)_InterlockedExchange64(
        reinterpret_cast<volatile LONG64*>(&HostIrp->CancelRoutine), 0LL);
    if (PrevCancel == 0) {
        CsqGuard.Release();
        return nullptr;
    }

    UnicornEmu::InvokeGuestFunction(
        HostCsq->CsqRemoveIrp, CsqUc, IrpUc, 0, 0, 2, nullptr, CsqGuard.LockedIrql);
    HostCtx->Irp = 0;
    HostIrp->Tail.Overlay.DriverContext[3] = nullptr;
    CsqGuard.Release();
    return (PVOID)IrpUc;
}

PVOID h_IoCsqRemoveNextIrp(PVOID Csq, PVOID PeekContext) {
    if (!Csq)
        return nullptr;
    const uint64_t CsqUc = (uint64_t)Csq;
    auto* HostCsq = (KevlarIoCsq*)UnicornMem::UcToHost(CsqUc);
    if (!HostCsq || (HostCsq->Type != kIoTypeCsq && HostCsq->Type != kIoTypeCsqEx))
        return nullptr;

    ScopedCsqLock CsqGuard;
    if (!CsqGuard.Acquire(CsqUc, HostCsq))
        return nullptr;

    uint64_t CurIrpUc = 0;
    for (int Guard = 0; Guard < 1024; ++Guard) {
        uint64_t NextIrpUc = 0;
        if (!UnicornEmu::InvokeGuestFunction(
                HostCsq->CsqPeekNextIrp, CsqUc, CurIrpUc, (uint64_t)PeekContext, 0, 3, &NextIrpUc, CsqGuard.LockedIrql)) {
            break;
        }
        if (!NextIrpUc)
            break;
        auto* HostIrp = (_IRP*)UnicornMem::UcToHost(NextIrpUc);
        if (!HostIrp)
            break;

        const uint64_t PrevCancel = (uint64_t)_InterlockedExchange64(
            reinterpret_cast<volatile LONG64*>(&HostIrp->CancelRoutine), 0LL);
        if (PrevCancel == 0) {
            CurIrpUc = NextIrpUc;
            continue;
        }

        UnicornEmu::InvokeGuestFunction(
            HostCsq->CsqRemoveIrp, CsqUc, NextIrpUc, 0, 0, 2, nullptr, CsqGuard.LockedIrql);
        uint64_t CtxPtrUc = (uint64_t)HostIrp->Tail.Overlay.DriverContext[3];
        if (auto* RawCtx = CtxPtrUc ? (KevlarIoCsqIrpContext*)UnicornMem::UcToHost(CtxPtrUc) : nullptr) {
            if (RawCtx->Type == kIoTypeCsqIrpContext) {
                RawCtx->Irp = 0;
            }
        }
        HostIrp->Tail.Overlay.DriverContext[3] = nullptr;
        CsqGuard.Release();
        return (PVOID)NextIrpUc;
    }

    CsqGuard.Release();
    return nullptr;
}

void h_IoRegisterDriverReinitialization(
    _DRIVER_OBJECT* DriverObject,
    PVOID DriverReinitializationRoutine,
    PVOID Context)
{
    if (!DriverObject || !DriverReinitializationRoutine)
        return;
    const uint64_t DrvUc = (uint64_t)DriverObject;
    if (auto* HostDrv = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvUc)) {
        HostDrv->Flags |= 0x08u; // DRVO_REINIT_REGISTERED
    }
    ULONG PendingSeq = 0;
    {
        std::lock_guard<std::mutex> Guard(gReinitMu);
        gDriverReinitQueue.push_back(DriverReinitEntry{
            DrvUc, (uint64_t)DriverReinitializationRoutine, (uint64_t)Context
        });
        PendingSeq = gDriverReinitCounts[DrvUc] + (ULONG)gDriverReinitQueue.size();
    }
    KevlarTelemetry::RecordCallback("DriverReinit", (uint64_t)DriverReinitializationRoutine, PendingSeq, "registered");
    Logger::Log("{GRN}\tIoRegisterDriverReinitialization: drv=0x%llx fn=%p ctx=%p{RESET}\n",
        DrvUc, DriverReinitializationRoutine, Context);
}

void h_IoRegisterBootDriverReinitialization(
    _DRIVER_OBJECT* DriverObject,
    PVOID DriverReinitializationRoutine,
    PVOID Context)
{
    if (!DriverObject || !DriverReinitializationRoutine)
        return;
    const uint64_t DrvUc = (uint64_t)DriverObject;
    if (auto* HostDrv = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvUc)) {
        HostDrv->Flags |= 0x20u; // DRVO_BOOTREINIT_REGISTERED
    }
    ULONG PendingSeq = 0;
    {
        std::lock_guard<std::mutex> Guard(gReinitMu);
        gBootReinitQueue.push_back(DriverReinitEntry{
            DrvUc, (uint64_t)DriverReinitializationRoutine, (uint64_t)Context
        });
        PendingSeq = gBootReinitCounts[DrvUc] + (ULONG)gBootReinitQueue.size();
    }
    KevlarTelemetry::RecordCallback("BootDriverReinit", (uint64_t)DriverReinitializationRoutine, PendingSeq, "registered");
    Logger::Log("{GRN}\tIoRegisterBootDriverReinitialization: drv=0x%llx fn=%p ctx=%p{RESET}\n",
        DrvUc, DriverReinitializationRoutine, Context);
}

uint32_t IoDispatchDriverReinitializationRoutines(bool DriverEntrySucceeded) {
    if (!DriverEntrySucceeded) {
        std::lock_guard<std::mutex> Guard(gReinitMu);
        gBootReinitQueue.clear();
        gDriverReinitQueue.clear();
        return 0;
    }

    uint32_t TotalExecuted = 0;
    auto DrainQueueBounded = [&](bool IsBoot) {
        for (int Pass = 0; Pass < 16 && !KevlarGlobal::StopRequested; ++Pass) {
            std::vector<DriverReinitEntry> Batch;
            {
                std::lock_guard<std::mutex> Guard(gReinitMu);
                auto& Q = IsBoot ? gBootReinitQueue : gDriverReinitQueue;
                if (Q.empty())
                    break;
                Batch.assign(Q.begin(), Q.end());
                Q.clear();
            }
            for (const auto& Ent : Batch) {
                if (KevlarGlobal::StopRequested)
                    break;
                ULONG CallCount = 1;
                {
                    std::lock_guard<std::mutex> Guard(gReinitMu);
                    CallCount = ++(IsBoot ? gBootReinitCounts[Ent.DriverObjUc] : gDriverReinitCounts[Ent.DriverObjUc]);
                }
                if (auto* HostDrv = (_DRIVER_OBJECT*)UnicornMem::UcToHost(Ent.DriverObjUc)) {
                    HostDrv->Flags &= ~(IsBoot ? 0x20u : 0x08u);
                    if (HostDrv->DriverExtension) {
                        if (auto* HostExt = (_DRIVER_EXTENSION*)UnicornMem::UcToHost((uint64_t)HostDrv->DriverExtension)) {
                            HostExt->Count = CallCount;
                        }
                    }
                }
                Logger::Log("{CYN}\tExecuting %sReinitializationRoutine 0x%llx (drv=0x%llx ctx=0x%llx count=%u){RESET}\n",
                    IsBoot ? "BootDriver" : "Driver", Ent.RoutineUc, Ent.DriverObjUc, Ent.ContextUc, CallCount);
                if (UnicornEmu::InvokeGuestFunction(
                        Ent.RoutineUc, Ent.DriverObjUc, Ent.ContextUc, CallCount, 0, 3, nullptr, 0 /*PASSIVE_LEVEL*/)) {
                    KevlarTelemetry::RecordCallback(
                        IsBoot ? "BootDriverReinit" : "DriverReinit", Ent.RoutineUc, CallCount, "executed");
                    TotalExecuted++;
                }
            }
        }
    };

    // Windows NT (IopCallDriverReinitializationRoutines -> IopCallBootDriverReinitializationRoutines)
    // drains IoRegisterDriverReinitialization before IoRegisterBootDriverReinitialization.
    DrainQueueBounded(false);
    DrainQueueBounded(true);
    return TotalExecuted;
}

void IoResetCsqAndReinitState() {
    {
        std::lock_guard<std::mutex> Guard(gReinitMu);
        gBootReinitQueue.clear();
        gDriverReinitQueue.clear();
        gBootReinitCounts.clear();
        gDriverReinitCounts.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gPowerCbMu);
        gActivePowerHandles.clear();
    }
}

PVOID h_IoAllocateErrorLogEntry(PVOID IoObject, UCHAR EntrySize) {
    if (!IoObject || EntrySize < 0x30u || EntrySize > 0xF0u)
        return nullptr;
    auto* Uc = GetActiveIoCsqEngine();
    if (!Uc)
        return nullptr;
    uint64_t EntryUc = UnicornMem::AllocatePoolWithTag(Uc, EntrySize, 'gLrE');
    if (auto* HostPtr = EntryUc ? UnicornMem::UcToHost(EntryUc) : nullptr) {
        memset(HostPtr, 0, EntrySize);
    }
    return (PVOID)EntryUc;
}

void h_IoWriteErrorLogEntry(PVOID ElEntry) {
    if (!ElEntry)
        return;
    uint32_t ErrCode = 0;
    uint32_t FinalStatus = 0;
    if (const auto* HostEntry = (const uint8_t*)UnicornMem::UcToHost((uint64_t)ElEntry)) {
        ErrCode = *(const uint32_t*)(HostEntry + 0x0C);
        FinalStatus = *(const uint32_t*)(HostEntry + 0x14);
    }
    Logger::Log("{YEL}\tIoWriteErrorLogEntry: entry=0x%llx ErrorCode=0x%08x FinalStatus=0x%08x{RESET}\n",
        (uint64_t)ElEntry, ErrCode, FinalStatus);
    h_IoFreeErrorLogEntry(ElEntry);
}

void h_IoFreeErrorLogEntry(PVOID ElEntry) {
    if (!ElEntry)
        return;
    uint64_t EntryUc = (uint64_t)ElEntry;
    if (UnicornMem::IsTracked(EntryUc)) {
        UnicornMem::FreePool(GetActiveIoCsqEngine(), EntryUc);
    }
}

NTSTATUS h_PoCallDriver(_DEVICE_OBJECT* DeviceObject, PVOID Irp) {
    return h_IofCallDriver(DeviceObject, Irp);
}

void h_PoStartNextPowerIrp(PVOID Irp) {
    (void)Irp;
}

ULONG h_PoSetPowerState(_DEVICE_OBJECT* DeviceObject, uint32_t Type, ULONG State) {
    (void)DeviceObject; (void)Type;
    return State;
}

NTSTATUS h_PoRegisterPowerSettingCallback(
    _DEVICE_OBJECT* DeviceObject,
    LPCGUID SettingGuid,
    PVOID Callback,
    PVOID Context,
    PVOID* Handle)
{
    (void)DeviceObject;
    if (!SettingGuid || !Callback)
        return STATUS_INVALID_PARAMETER;

    uint64_t NewHandle = 0;
    {
        std::lock_guard<std::mutex> Guard(gPowerCbMu);
        NewHandle = gNextPowerRegHandle++;
        gActivePowerHandles.insert(NewHandle);
    }
    if (Handle) {
        if (auto* HostOut = UcPtr(Handle))
            *HostOut = (PVOID)NewHandle;
    }
    Logger::Log("{CYN}\tPoRegisterPowerSettingCallback: cb=%p ctx=%p -> handle=0x%llx{RESET}\n",
        Callback, Context, NewHandle);
    return STATUS_SUCCESS;
}

NTSTATUS h_PoUnregisterPowerSettingCallback(PVOID Handle) {
    if (!Handle)
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gPowerCbMu);
    gActivePowerHandles.erase((uint64_t)Handle);
    return STATUS_SUCCESS;
}
