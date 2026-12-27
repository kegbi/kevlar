#include "include/common.h"
#include "ke_apc.h"
#include "ke_misc.h"
#include "ke_event.h"
#include "api/ps/ps_process.h"
#include "core/process/unicorn_threading.h"
#include <atomic>
#include <deque>
#include <mutex>
#include <unordered_map>
#include <vector>

namespace {

constexpr LONG kKThreadApcQueueableBit = 0x4000L;

struct QueuedApcEntry {
    uint64_t ApcUc = 0;
    uint64_t KernelRoutineUc = 0;
    uint64_t RundownRoutineUc = 0;
    uint64_t NormalRoutineUc = 0;
    uint64_t NormalContextUc = 0;
    uint64_t SysArg1Uc = 0;
    uint64_t SysArg2Uc = 0;
    uint8_t ApcMode = 0; // 0 = KernelMode, 1 = UserMode

    bool IsSpecialKernel() const { return ApcMode == 0 && NormalRoutineUc == 0; }
};

struct PerThreadApcQueue {
    HANDLE WakeEvent = nullptr;
    bool Terminated = false;
    bool SpecialKernelApcInProgress = false;
    bool NormalKernelApcInProgress = false;
    uint32_t ActiveWaitDepth = 0;
    bool ActiveWaitAlertable = false;
    uint8_t ActiveWaitMode = 0;
    bool DirectAlertWakePending = false;
    std::deque<QueuedApcEntry> SpecialKernelQueue;
    std::deque<QueuedApcEntry> NormalKernelQueue;
    std::deque<QueuedApcEntry> UserQueue;
};

std::mutex gApcMutex;
std::unordered_map<uint64_t, PerThreadApcQueue> gThreadApcMap;
std::atomic<uint32_t> gPendingKernelApcCount{ 0 };
thread_local int tApcDeliveryDepth = 0;

_ETHREAD* ResolveEthreadHostPtr(uint64_t ThreadUc) {
    if (!ThreadUc) return nullptr;
    if (auto* Host = (_ETHREAD*)UnicornMem::ResolveGuestToHost(ThreadUc))
        return Host;
    if (ThreadUc == ETHREAD_BASE_UC)
        return &FakeKernelThread;
    return nullptr;
}

PerThreadApcQueue& EnsureThreadQueueLocked(uint64_t ThreadUc) {
    auto& St = gThreadApcMap[ThreadUc];
    if (!St.WakeEvent) {
        St.WakeEvent = CreateEventW(nullptr, TRUE /*manual-reset*/, FALSE, nullptr);
    }
    return St;
}

void RebuildModeApcListLocked(
    uint64_t HeadUcAddr,
    _LIST_ENTRY& HeadHost,
    const std::deque<QueuedApcEntry>* PrimaryQ,
    const std::deque<QueuedApcEntry>* SecondaryQ)
{
    std::vector<uint64_t> NodeLinksUc;
    std::vector<_LIST_ENTRY*> NodeLinksHost;
    auto Collect = [&](const std::deque<QueuedApcEntry>* Q) {
        if (!Q) return;
        for (const auto& Item : *Q) {
            if (auto* HostApc = (_KAPC*)UnicornMem::ResolveGuestToHost(Item.ApcUc)) {
                NodeLinksUc.push_back(Item.ApcUc + offsetof(_KAPC, ApcListEntry));
                NodeLinksHost.push_back(&HostApc->ApcListEntry);
            }
        }
    };
    Collect(PrimaryQ);
    Collect(SecondaryQ);

    if (NodeLinksUc.empty()) {
        HeadHost.Flink = (PLIST_ENTRY)HeadUcAddr;
        HeadHost.Blink = (PLIST_ENTRY)HeadUcAddr;
        return;
    }

    HeadHost.Flink = (PLIST_ENTRY)NodeLinksUc.front();
    HeadHost.Blink = (PLIST_ENTRY)NodeLinksUc.back();
    for (size_t I = 0; I < NodeLinksUc.size(); ++I) {
        uint64_t PrevUc = (I == 0) ? HeadUcAddr : NodeLinksUc[I - 1];
        uint64_t NextUc = (I + 1 == NodeLinksUc.size()) ? HeadUcAddr : NodeLinksUc[I + 1];
        NodeLinksHost[I]->Flink = (PLIST_ENTRY)NextUc;
        NodeLinksHost[I]->Blink = (PLIST_ENTRY)PrevUc;
    }
}

void SyncGuestApcStateLocked(uint64_t ThreadUc, _ETHREAD* HostEth, const PerThreadApcQueue& St) {
    if (!HostEth) HostEth = ResolveEthreadHostPtr(ThreadUc);
    if (!HostEth) return;

    const uint64_t Head0Uc = ThreadUc + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]);
    const uint64_t Head1Uc = ThreadUc + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]);
    RebuildModeApcListLocked(Head0Uc, HostEth->Tcb.ApcState.ApcListHead[0], &St.SpecialKernelQueue, &St.NormalKernelQueue);
    RebuildModeApcListLocked(Head1Uc, HostEth->Tcb.ApcState.ApcListHead[1], &St.UserQueue, nullptr);

    HostEth->Tcb.ApcState.KernelApcPending =
        (!St.SpecialKernelQueue.empty() || !St.NormalKernelQueue.empty()) ? 1u : 0u;
    HostEth->Tcb.ApcState.UserApcPendingAll = (!St.UserQueue.empty()) ? 2u : 0u;
}

void UnlinkDetachedGuestApc(uint64_t ApcUc) {
    if (auto* HostApc = (_KAPC*)UnicornMem::ResolveGuestToHost(ApcUc)) {
        HostApc->Inserted = 0;
        HostApc->ApcListEntry.Flink = nullptr;
        HostApc->ApcListEntry.Blink = nullptr;
    }
}

void ExecuteSingleApcItem(uc_engine* Uc, const QueuedApcEntry& Item, bool RunNormalRoutineIfPresent) {
    if (!Uc || KevlarGlobal::StopRequested)
        return;

    uint64_t KernelRoutineUc = Item.KernelRoutineUc;
    uint64_t NormalRoutineUc = Item.NormalRoutineUc;
    uint64_t NormalContextUc = Item.NormalContextUc;
    uint64_t SysArg1Uc = Item.SysArg1Uc;
    uint64_t SysArg2Uc = Item.SysArg2Uc;

    if (KernelRoutineUc != 0) {
        uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(Uc, 32, 'aPeK');
        auto* ScratchHost = (uint64_t*)UnicornMem::UcToHost(ScratchUc);
        if (ScratchUc && ScratchHost) {
            ScratchHost[0] = NormalRoutineUc;
            ScratchHost[1] = NormalContextUc;
            ScratchHost[2] = SysArg1Uc;
            ScratchHost[3] = SysArg2Uc;
            UnicornEmu::InvokeGuestFunction(
                KernelRoutineUc,
                Item.ApcUc,
                ScratchUc + 0,
                ScratchUc + 8,
                ScratchUc + 16,
                5,
                nullptr,
                1 /* APC_LEVEL */,
                0xFFFFFFFFu,
                0x20000ULL,
                ScratchUc + 24);
            NormalRoutineUc = ScratchHost[0];
            NormalContextUc = ScratchHost[1];
            SysArg1Uc = ScratchHost[2];
            SysArg2Uc = ScratchHost[3];
            UnicornMem::FreePool(Uc, ScratchUc);
        }
    }

    if (RunNormalRoutineIfPresent && NormalRoutineUc != 0 && !KevlarGlobal::StopRequested) {
        UnicornEmu::InvokeGuestFunction(
            NormalRoutineUc,
            NormalContextUc,
            SysArg1Uc,
            SysArg2Uc,
            0,
            3,
            nullptr,
            0 /* PASSIVE_LEVEL */,
            0xFFFFFFFFu,
            0x20000ULL);
    }
}

bool DeliverOneUserApcOnCurrentThread(uc_engine* Uc, uint64_t CurThreadUc) {
    if (!Uc || KevlarGlobal::StopRequested)
        return false;
    if (UnicornEmu::GetEngineIrql(Uc) >= 1)
        return false;
    auto* HostEth = ResolveEthreadHostPtr(CurThreadUc);
    if (HostEth && HostEth->Tcb.SpecialApcDisable != 0)
        return false;

    QueuedApcEntry Item{};
    {
        std::lock_guard<std::mutex> Lock(gApcMutex);
        auto It = gThreadApcMap.find(CurThreadUc);
        if (It == gThreadApcMap.end() || It->second.Terminated || It->second.UserQueue.empty())
            return false;
        Item = It->second.UserQueue.front();
        It->second.UserQueue.pop_front();
        UnlinkDetachedGuestApc(Item.ApcUc);
        SyncGuestApcStateLocked(CurThreadUc, HostEth, It->second);
    }

    struct ScopedDepth {
        ScopedDepth() { ++tApcDeliveryDepth; }
        ~ScopedDepth() { --tApcDeliveryDepth; }
    } DepthGuard;

    ExecuteSingleApcItem(Uc, Item, /*RunNormalRoutineIfPresent=*/true);
    return true;
}

void UpdateWakeEventForWaitStateLocked(
    PerThreadApcQueue& St,
    _ETHREAD* HostEth,
    uint8_t CurIrql,
    uint8_t WaitMode,
    bool Alertable)
{
    if (!St.WakeEvent)
        return;

    const SHORT SpecDis = HostEth ? HostEth->Tcb.SpecialApcDisable : 0;
    const SHORT KernDis = HostEth ? HostEth->Tcb.KernelApcDisable : 0;

    bool HasDeliverableKernelApc = false;
    if (CurIrql == 0 && SpecDis == 0) {
        if (!St.SpecialKernelQueue.empty() && !St.SpecialKernelApcInProgress)
            HasDeliverableKernelApc = true;
        else if (!St.NormalKernelQueue.empty() && KernDis == 0 && !St.NormalKernelApcInProgress)
            HasDeliverableKernelApc = true;
    }

    bool HasAlertOrUserBreak = false;
    if (Alertable) {
        if (St.DirectAlertWakePending) {
            HasAlertOrUserBreak = true;
        } else if (HostEth && HostEth->Tcb.Alerted[WaitMode & 1u] != 0) {
            HasAlertOrUserBreak = true;
        } else if ((WaitMode & 1u) == 1u && !St.UserQueue.empty() && CurIrql == 0 && SpecDis == 0) {
            HasAlertOrUserBreak = true;
        } else if (HostEth && HostEth->Tcb.Alerted[0] != 0) {
            HasAlertOrUserBreak = true;
        }
    }

    if (HasDeliverableKernelApc || HasAlertOrUserBreak)
        SetEvent(St.WakeEvent);
    else
        ResetEvent(St.WakeEvent);
}

} // namespace

bool KeHasPendingKernelApcsFast() {
    return gPendingKernelApcCount.load(std::memory_order_relaxed) > 0;
}

void h_KeInitializeApc(
    _KAPC* Apc,
    _KTHREAD* Thread,
    uint8_t Environment,
    void* KernelRoutine,
    void* RundownRoutine,
    void* NormalRoutine,
    uint8_t ApcMode,
    void* NormalContext)
{
    auto* HostApc = Apc ? UcPtr(Apc) : nullptr;
    if (!HostApc)
        return;

    uint64_t TargetThreadUc = Thread ? (uint64_t)Thread : UnicornThread::GetCurrentEthreadUc();
    auto* TargetEth = ResolveEthreadHostPtr(TargetThreadUc);
    memset(HostApc, 0, sizeof(_KAPC));
    HostApc->Type = 0x12; // ApcObject
    HostApc->Size = sizeof(_KAPC);
    HostApc->Thread = (_KTHREAD*)TargetThreadUc;
    // KAPC_ENVIRONMENT: Original=0, Attached=1, Current=2, Insert=3
    HostApc->ApcStateIndex = (Environment == 2u)
        ? (TargetEth ? TargetEth->Tcb.ApcStateIndex : (CHAR)0)
        : (CHAR)Environment;
    HostApc->Reserved[0] = KernelRoutine;
    HostApc->Reserved[1] = RundownRoutine;
    HostApc->Reserved[2] = NormalRoutine;
    // NT rule: when NormalRoutine == NULL, ApcMode is forced to KernelMode (0) and NormalContext is NULL.
    HostApc->ApcMode = NormalRoutine ? (CHAR)(ApcMode & 1u) : 0;
    HostApc->NormalContext = NormalRoutine ? NormalContext : nullptr;

    Logger::Log("{CYN}\tKeInitializeApc: apc=%p thread=0x%llx env=%u mode=%u kr=%p rr=%p nr=%p{RESET}\n",
        Apc, TargetThreadUc, Environment, (unsigned)HostApc->ApcMode, KernelRoutine, RundownRoutine, NormalRoutine);
}

BOOLEAN h_KeInsertQueueApc(
    _KAPC* Apc,
    void* SystemArgument1,
    void* SystemArgument2,
    uint8_t Increment)
{
    (void)Increment;
    if (!Apc)
        return FALSE;
    auto* HostApc = UcPtr(Apc);
    if (!HostApc)
        return FALSE;

    const uint64_t TargetThreadUc = HostApc->Thread ? (uint64_t)HostApc->Thread : UnicornThread::GetCurrentEthreadUc();
    auto* HostEth = ResolveEthreadHostPtr(TargetThreadUc);

    uint8_t EffMode = 0;
    {
        std::lock_guard<std::mutex> Lock(gApcMutex);
        if (HostApc->Inserted != 0)
            return FALSE;

        auto& St = EnsureThreadQueueLocked(TargetThreadUc);
        if (St.Terminated ||
            (HostEth && (HostEth->Tcb.State == 4 || (HostEth->Tcb.MiscFlags & kKThreadApcQueueableBit) == 0))) {
            Logger::Log("{YEL}\tKeInsertQueueApc: rejected on terminated/non-queueable thread 0x%llx{RESET}\n", TargetThreadUc);
            return FALSE;
        }

        if (HostApc->ApcStateIndex == 3 /* InsertApcEnvironment */) {
            HostApc->ApcStateIndex = HostEth ? HostEth->Tcb.ApcStateIndex : (CHAR)0;
        }
        HostApc->Inserted = 1;
        HostApc->SystemArgument1 = SystemArgument1;
        HostApc->SystemArgument2 = SystemArgument2;

        const uint64_t NormalRoutineUc = (uint64_t)HostApc->Reserved[2];
        EffMode = (NormalRoutineUc != 0) ? ((uint8_t)HostApc->ApcMode & 1u) : 0u;

        QueuedApcEntry Entry{};
        Entry.ApcUc = (uint64_t)Apc;
        Entry.KernelRoutineUc = (uint64_t)HostApc->Reserved[0];
        Entry.RundownRoutineUc = (uint64_t)HostApc->Reserved[1];
        Entry.NormalRoutineUc = NormalRoutineUc;
        Entry.NormalContextUc = (uint64_t)HostApc->NormalContext;
        Entry.SysArg1Uc = (uint64_t)SystemArgument1;
        Entry.SysArg2Uc = (uint64_t)SystemArgument2;
        Entry.ApcMode = EffMode;

        if (EffMode == 0) {
            if (Entry.IsSpecialKernel())
                St.SpecialKernelQueue.push_back(Entry);
            else
                St.NormalKernelQueue.push_back(Entry);
            gPendingKernelApcCount.fetch_add(1, std::memory_order_release);
        } else {
            if (Entry.KernelRoutineUc != 0 && Entry.NormalRoutineUc == 0)
                St.UserQueue.push_front(Entry);
            else
                St.UserQueue.push_back(Entry);
        }

        SyncGuestApcStateLocked(TargetThreadUc, HostEth, St);
        if (St.WakeEvent)
            SetEvent(St.WakeEvent);
    }

    Logger::Log("{CYN}\tKeInsertQueueApc: queued apc=%p -> thread=0x%llx mode=%u arg1=%p arg2=%p{RESET}\n",
        Apc, TargetThreadUc, (unsigned)EffMode, SystemArgument1, SystemArgument2);

    if (EffMode == 0 && TargetThreadUc == UnicornThread::GetCurrentEthreadUc()) {
        KeDeliverPendingApcsForCurrentThread();
    }
    return TRUE;
}

BOOLEAN h_KeRemoveQueueApc(_KAPC* Apc) {
    if (!Apc)
        return FALSE;
    auto* HostApc = UcPtr(Apc);
    if (!HostApc)
        return FALSE;

    const uint64_t ApcUc = (uint64_t)Apc;
    const uint64_t TargetThreadUc = HostApc->Thread ? (uint64_t)HostApc->Thread : UnicornThread::GetCurrentEthreadUc();

    std::lock_guard<std::mutex> Lock(gApcMutex);
    if (HostApc->Inserted == 0)
        return FALSE;

    auto It = gThreadApcMap.find(TargetThreadUc);
    if (It == gThreadApcMap.end()) {
        HostApc->Inserted = 0;
        return FALSE;
    }

    auto EraseFromDeque = [&](std::deque<QueuedApcEntry>& Q, bool IsKernel) -> bool {
        for (auto QIt = Q.begin(); QIt != Q.end(); ++QIt) {
            if (QIt->ApcUc == ApcUc) {
                Q.erase(QIt);
                if (IsKernel)
                    gPendingKernelApcCount.fetch_sub(1, std::memory_order_acq_rel);
                return true;
            }
        }
        return false;
    };

    bool Removed = EraseFromDeque(It->second.SpecialKernelQueue, true) ||
                   EraseFromDeque(It->second.NormalKernelQueue, true) ||
                   EraseFromDeque(It->second.UserQueue, false);
    UnlinkDetachedGuestApc(ApcUc);
    SyncGuestApcStateLocked(TargetThreadUc, nullptr, It->second);
    return Removed ? TRUE : FALSE;
}

PVOID h_KeFlushQueueApc(_KTHREAD* Thread, uint8_t ApcMode) {
    const uint64_t TargetThreadUc = Thread ? (uint64_t)Thread : UnicornThread::GetCurrentEthreadUc();
    const uint8_t Mode = ApcMode & 1u;

    std::lock_guard<std::mutex> Lock(gApcMutex);
    auto It = gThreadApcMap.find(TargetThreadUc);
    if (It == gThreadApcMap.end())
        return nullptr;

    std::vector<QueuedApcEntry> Flushed;
    if (Mode == 0) {
        uint32_t RemovedKern = (uint32_t)(It->second.SpecialKernelQueue.size() + It->second.NormalKernelQueue.size());
        Flushed.insert(Flushed.end(), It->second.SpecialKernelQueue.begin(), It->second.SpecialKernelQueue.end());
        Flushed.insert(Flushed.end(), It->second.NormalKernelQueue.begin(), It->second.NormalKernelQueue.end());
        It->second.SpecialKernelQueue.clear();
        It->second.NormalKernelQueue.clear();
        if (RemovedKern > 0)
            gPendingKernelApcCount.fetch_sub(RemovedKern, std::memory_order_acq_rel);
    } else {
        Flushed.insert(Flushed.end(), It->second.UserQueue.begin(), It->second.UserQueue.end());
        It->second.UserQueue.clear();
    }

    SyncGuestApcStateLocked(TargetThreadUc, nullptr, It->second);
    if (Flushed.empty())
        return nullptr;

    // NT returns a circular LIST_ENTRY chain starting at the first flushed _KAPC::ApcListEntry with Inserted = 0.
    std::vector<uint64_t> LinksUc;
    std::vector<_LIST_ENTRY*> LinksHost;
    for (const auto& E : Flushed) {
        if (auto* HostApc = (_KAPC*)UnicornMem::ResolveGuestToHost(E.ApcUc)) {
            HostApc->Inserted = 0;
            LinksUc.push_back(E.ApcUc + offsetof(_KAPC, ApcListEntry));
            LinksHost.push_back(&HostApc->ApcListEntry);
        }
    }
    if (LinksUc.empty())
        return nullptr;

    for (size_t I = 0; I < LinksUc.size(); ++I) {
        LinksHost[I]->Flink = (PLIST_ENTRY)LinksUc[(I + 1) % LinksUc.size()];
        LinksHost[I]->Blink = (PLIST_ENTRY)LinksUc[(I + LinksUc.size() - 1) % LinksUc.size()];
    }
    return (PVOID)LinksUc.front();
}

bool KeDeliverPendingApcsForCurrentThread() {
    if (tApcDeliveryDepth >= 8 || KevlarGlobal::StopRequested)
        return false;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return false;

    const uint64_t CurThreadUc = UnicornThread::GetCurrentEthreadUc();
    bool DeliveredAny = false;

    for (int Guard = 0; Guard < 64 && !KevlarGlobal::StopRequested; ++Guard) {
        if (UnicornEmu::GetEngineIrql(Uc) >= 1)
            break;

        auto* HostEth = ResolveEthreadHostPtr(CurThreadUc);
        const SHORT SpecDisable = HostEth ? HostEth->Tcb.SpecialApcDisable : 0;
        const SHORT KernDisable = HostEth ? HostEth->Tcb.KernelApcDisable : 0;
        if (SpecDisable != 0)
            break;

        QueuedApcEntry Item{};
        bool IsSpecial = false;
        bool Popped = false;
        {
            std::lock_guard<std::mutex> Lock(gApcMutex);
            auto It = gThreadApcMap.find(CurThreadUc);
            if (It == gThreadApcMap.end() || It->second.Terminated)
                break;

            if (!It->second.SpecialKernelQueue.empty() && !It->second.SpecialKernelApcInProgress) {
                Item = It->second.SpecialKernelQueue.front();
                It->second.SpecialKernelQueue.pop_front();
                gPendingKernelApcCount.fetch_sub(1, std::memory_order_acq_rel);
                It->second.SpecialKernelApcInProgress = true;
                IsSpecial = true;
                Popped = true;
                if (HostEth) HostEth->Tcb.ApcState.SpecialApcInProgress = 1;
            } else if (!It->second.NormalKernelQueue.empty() &&
                       KernDisable == 0 &&
                       !It->second.NormalKernelApcInProgress) {
                Item = It->second.NormalKernelQueue.front();
                It->second.NormalKernelQueue.pop_front();
                gPendingKernelApcCount.fetch_sub(1, std::memory_order_acq_rel);
                It->second.NormalKernelApcInProgress = true;
                IsSpecial = false;
                Popped = true;
                if (HostEth) HostEth->Tcb.ApcState.KernelApcInProgress = 1;
            }

            if (Popped) {
                UnlinkDetachedGuestApc(Item.ApcUc);
                SyncGuestApcStateLocked(CurThreadUc, HostEth, It->second);
            }
        }

        if (!Popped)
            break;

        {
            struct ScopedDepth {
                ScopedDepth() { ++tApcDeliveryDepth; }
                ~ScopedDepth() { --tApcDeliveryDepth; }
            } DepthGuard;

            ExecuteSingleApcItem(Uc, Item, /*RunNormalRoutineIfPresent=*/!IsSpecial);
        }

        {
            std::lock_guard<std::mutex> Lock(gApcMutex);
            auto* PostEth = ResolveEthreadHostPtr(CurThreadUc);
            auto It = gThreadApcMap.find(CurThreadUc);
            if (IsSpecial) {
                if (It != gThreadApcMap.end()) It->second.SpecialKernelApcInProgress = false;
                if (PostEth) PostEth->Tcb.ApcState.SpecialApcInProgress = 0;
            } else {
                if (It != gThreadApcMap.end()) It->second.NormalKernelApcInProgress = false;
                if (PostEth) PostEth->Tcb.ApcState.KernelApcInProgress = 0;
            }
        }
        DeliveredAny = true;
    }

    return DeliveredAny;
}

void KeNotifyThreadApcUnmasked(uint64_t ThreadUc) {
    if (!ThreadUc)
        return;
    auto* HostEth = ResolveEthreadHostPtr(ThreadUc);
    std::lock_guard<std::mutex> Lock(gApcMutex);
    auto It = gThreadApcMap.find(ThreadUc);
    if (It == gThreadApcMap.end() || It->second.Terminated || !It->second.WakeEvent)
        return;
    const SHORT SpecDis = HostEth ? HostEth->Tcb.SpecialApcDisable : 0;
    const SHORT KernDis = HostEth ? HostEth->Tcb.KernelApcDisable : 0;
    if (SpecDis == 0 &&
        ((!It->second.SpecialKernelQueue.empty() && !It->second.SpecialKernelApcInProgress) ||
         (!It->second.NormalKernelQueue.empty() && KernDis == 0 && !It->second.NormalKernelApcInProgress))) {
        SetEvent(It->second.WakeEvent);
    }
}

BOOLEAN h_KeTestAlertThread(uint8_t AlertMode) {
    const uint8_t Mode = AlertMode & 1u;
    const uint64_t CurThreadUc = UnicornThread::GetCurrentEthreadUc();
    auto* HostEth = ResolveEthreadHostPtr(CurThreadUc);

    KeDeliverPendingApcsForCurrentThread();

    BOOLEAN PrevAlerted = FALSE;
    bool ShouldDeliverUserApc = false;
    {
        std::lock_guard<std::mutex> Lock(gApcMutex);
        if (HostEth) {
            PrevAlerted = HostEth->Tcb.Alerted[Mode] ? TRUE : FALSE;
            HostEth->Tcb.Alerted[Mode] = 0;
        }
        if (!PrevAlerted && Mode == 1u) {
            auto It = gThreadApcMap.find(CurThreadUc);
            if (It != gThreadApcMap.end() && !It->second.UserQueue.empty()) {
                ShouldDeliverUserApc = true;
            }
        }
    }

    if (ShouldDeliverUserApc) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        DeliverOneUserApcOnCurrentThread(Uc, CurThreadUc);
    }

    Logger::Log("{CYN}\tKeTestAlertThread: mode=%u -> prev=%u{RESET}\n", (unsigned)Mode, (unsigned)PrevAlerted);
    return PrevAlerted;
}

BOOLEAN h_KeAlertThread(void* Thread, uint8_t AlertMode) {
    const uint8_t Mode = AlertMode & 1u;
    const uint64_t TargetThreadUc = Thread ? (uint64_t)Thread : UnicornThread::GetCurrentEthreadUc();
    auto* HostEth = ResolveEthreadHostPtr(TargetThreadUc);
    if (!HostEth)
        return FALSE;

    BOOLEAN PrevAlerted = FALSE;
    {
        std::lock_guard<std::mutex> Lock(gApcMutex);
        auto& St = EnsureThreadQueueLocked(TargetThreadUc);
        PrevAlerted = HostEth->Tcb.Alerted[Mode] ? TRUE : FALSE;
        if (!PrevAlerted) {
            // In Windows NT (KeAlertThread): if the target thread is currently in an alertable wait whose WaitMode >= AlertMode
            // (i.e., KernelMode alert unblocks both KernelMode and UserMode alertable waits; UserMode alert unblocks UserMode
            // alertable waits), unblock the wait directly with STATUS_ALERTED without leaving Alerted[Mode] sticky!
            const bool CanUnblockActiveWait =
                (St.ActiveWaitDepth > 0 && St.ActiveWaitAlertable &&
                 (Mode == 0u || St.ActiveWaitMode == 1u));
            if (CanUnblockActiveWait) {
                St.DirectAlertWakePending = true;
            } else {
                HostEth->Tcb.Alerted[Mode] = 1;
            }
        }
        if (St.WakeEvent)
            SetEvent(St.WakeEvent);
    }

    Logger::Log("{MAG}\tKeAlertThread: thread=0x%llx mode=%u -> prev=%u{RESET}\n",
        TargetThreadUc, (unsigned)Mode, (unsigned)PrevAlerted);
    return PrevAlerted;
}

NTSTATUS h_ZwAlertThread(HANDLE ThreadHandle) {
    uint64_t TargetThreadUc = 0;
    const uint64_t RawHandle = (uint64_t)(uintptr_t)ThreadHandle;
    if (RawHandle == (uint64_t)(int64_t)-2 || RawHandle == 0xFFFFFFFFFFFFFFFEULL) {
        TargetThreadUc = UnicornThread::GetCurrentEthreadUc();
    } else if (uint64_t Obj = (uint64_t)HandleManager::GetKernelObject((uintptr_t)ThreadHandle)) {
        TargetThreadUc = Obj;
    } else {
        uint64_t Tid = 0;
        if (!LookupSyntheticThreadByHandle(ThreadHandle, TargetThreadUc, Tid) || !TargetThreadUc) {
            return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
        }
    }
    if (!TargetThreadUc) {
        return (NTSTATUS)0xC0000008L;
    }
    h_KeAlertThread((void*)TargetThreadUc, 0 /*KernelMode*/);
    return STATUS_SUCCESS;
}

HANDLE KeGetCurrentThreadApcWakeEvent() {
    const uint64_t CurThreadUc = UnicornThread::GetCurrentEthreadUc();
    std::lock_guard<std::mutex> Lock(gApcMutex);
    return EnsureThreadQueueLocked(CurThreadUc).WakeEvent;
}

KeScopedThreadWait::KeScopedThreadWait(uint8_t Mode, BOOLEAN IsAlertable)
    : ThreadUc(UnicornThread::GetCurrentEthreadUc())
    , WaitMode(Mode & 1u)
    , Alertable(IsAlertable != FALSE)
{
    std::lock_guard<std::mutex> Lock(gApcMutex);
    auto& St = EnsureThreadQueueLocked(ThreadUc);
    St.ActiveWaitDepth++;
    St.ActiveWaitAlertable = Alertable;
    St.ActiveWaitMode = WaitMode;
    if (auto* HostEth = ResolveEthreadHostPtr(ThreadUc)) {
        if (Alertable) HostEth->Tcb.MiscFlags |= 0x10L; // Alertable bit 4
        HostEth->Tcb.WaitMode = (CHAR)WaitMode;
    }
}

KeScopedThreadWait::~KeScopedThreadWait() {
    std::lock_guard<std::mutex> Lock(gApcMutex);
    auto It = gThreadApcMap.find(ThreadUc);
    if (It != gThreadApcMap.end()) {
        if (It->second.ActiveWaitDepth > 0)
            It->second.ActiveWaitDepth--;
        if (It->second.ActiveWaitDepth == 0) {
            It->second.ActiveWaitAlertable = false;
            if (auto* HostEth = ResolveEthreadHostPtr(ThreadUc)) {
                HostEth->Tcb.MiscFlags &= ~0x10L;
            }
        }
    }
}

bool KeServiceWaitApcsAndAlerts(uint8_t WaitMode, BOOLEAN Alertable, NTSTATUS& OutBreakStatus) {
    OutBreakStatus = STATUS_SUCCESS;
    const uint8_t Mode = WaitMode & 1u;
    const bool IsAlertable = (Alertable != FALSE);
    const uint64_t CurThreadUc = UnicornThread::GetCurrentEthreadUc();

    KeDeliverPendingApcsForCurrentThread();

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const uint8_t CurIrql = Uc ? UnicornEmu::GetEngineIrql(Uc) : 0u;
    auto* HostEth = ResolveEthreadHostPtr(CurThreadUc);
    const SHORT SpecDis = HostEth ? HostEth->Tcb.SpecialApcDisable : 0;

    bool DeliverUserApcNow = false;
    {
        std::lock_guard<std::mutex> Lock(gApcMutex);
        auto& St = EnsureThreadQueueLocked(CurThreadUc);

        if (IsAlertable) {
            if (St.DirectAlertWakePending) {
                St.DirectAlertWakePending = false;
                UpdateWakeEventForWaitStateLocked(St, HostEth, CurIrql, Mode, IsAlertable);
                OutBreakStatus = STATUS_ALERTED;
                return true;
            }
            if (HostEth && HostEth->Tcb.Alerted[Mode] != 0) {
                HostEth->Tcb.Alerted[Mode] = 0;
                UpdateWakeEventForWaitStateLocked(St, HostEth, CurIrql, Mode, IsAlertable);
                OutBreakStatus = STATUS_ALERTED;
                return true;
            }
            if (Mode == 1u && !St.UserQueue.empty() && CurIrql == 0 && SpecDis == 0) {
                DeliverUserApcNow = true;
            } else if (HostEth && HostEth->Tcb.Alerted[0] != 0) {
                HostEth->Tcb.Alerted[0] = 0;
                UpdateWakeEventForWaitStateLocked(St, HostEth, CurIrql, Mode, IsAlertable);
                OutBreakStatus = STATUS_ALERTED;
                return true;
            }
        }

        if (!DeliverUserApcNow) {
            UpdateWakeEventForWaitStateLocked(St, HostEth, CurIrql, Mode, IsAlertable);
        }
    }

    if (DeliverUserApcNow) {
        DeliverOneUserApcOnCurrentThread(Uc, CurThreadUc);
        {
            std::lock_guard<std::mutex> Lock(gApcMutex);
            auto It = gThreadApcMap.find(CurThreadUc);
            if (It != gThreadApcMap.end()) {
                UpdateWakeEventForWaitStateLocked(It->second, ResolveEthreadHostPtr(CurThreadUc), CurIrql, Mode, IsAlertable);
            }
        }
        OutBreakStatus = STATUS_USER_APC;
        return true;
    }

    return false;
}

void KeRundownThreadApcs(uint64_t ExitingEthreadUc) {
    if (!ExitingEthreadUc)
        return;

    std::vector<QueuedApcEntry> ToRundown;
    {
        std::lock_guard<std::mutex> Lock(gApcMutex);
        auto& St = EnsureThreadQueueLocked(ExitingEthreadUc);
        St.Terminated = true;
        if (auto* HostEth = ResolveEthreadHostPtr(ExitingEthreadUc)) {
            HostEth->Tcb.MiscFlags &= ~kKThreadApcQueueableBit;
        }

        uint32_t KernCnt = (uint32_t)(St.SpecialKernelQueue.size() + St.NormalKernelQueue.size());
        ToRundown.insert(ToRundown.end(), St.SpecialKernelQueue.begin(), St.SpecialKernelQueue.end());
        ToRundown.insert(ToRundown.end(), St.NormalKernelQueue.begin(), St.NormalKernelQueue.end());
        ToRundown.insert(ToRundown.end(), St.UserQueue.begin(), St.UserQueue.end());
        St.SpecialKernelQueue.clear();
        St.NormalKernelQueue.clear();
        St.UserQueue.clear();
        if (KernCnt > 0)
            gPendingKernelApcCount.fetch_sub(KernCnt, std::memory_order_acq_rel);

        for (const auto& Item : ToRundown) {
            UnlinkDetachedGuestApc(Item.ApcUc);
        }
        SyncGuestApcStateLocked(ExitingEthreadUc, nullptr, St);
    }

    if (ToRundown.empty() || KevlarGlobal::StopRequested)
        return;

    for (const auto& Item : ToRundown) {
        if (KevlarGlobal::StopRequested)
            break;
        if (Item.RundownRoutineUc != 0) {
            Logger::Log("{CYN}\tKeRundownThreadApcs: thread=0x%llx apc=0x%llx rundown=0x%llx{RESET}\n",
                ExitingEthreadUc, Item.ApcUc, Item.RundownRoutineUc);
            UnicornEmu::InvokeGuestFunction(
                Item.RundownRoutineUc,
                Item.ApcUc,
                0, 0, 0,
                1,
                nullptr,
                0 /* PASSIVE_LEVEL */,
                0xFFFFFFFFu,
                0x20000ULL);
        }
    }
}

void KeResetApcSubsystem() {
    std::lock_guard<std::mutex> Lock(gApcMutex);
    for (auto& [TidUc, St] : gThreadApcMap) {
        (void)TidUc;
        if (St.WakeEvent) {
            CloseHandle(St.WakeEvent);
            St.WakeEvent = nullptr;
        }
    }
    gThreadApcMap.clear();
    gPendingKernelApcCount.store(0, std::memory_order_release);
}

NTSTATUS h_ZwDelayExecution(BOOLEAN Alertable, PLARGE_INTEGER DelayInterval) {
    char Mode = 0;
    if (const auto* Eth = UnicornThread::GetCurrentEthread()) {
        Mode = (Eth->Tcb.PreviousMode & 1) ? 1 : 0;
    }
    return h_KeDelayExecutionThread(Mode, Alertable, DelayInterval);
}

NTSTATUS h_ZwWaitForMultipleObjects(
    ULONG ObjectCount,
    HANDLE* ObjectsArray,
    uint32_t WaitType,
    BOOLEAN Alertable,
    PLARGE_INTEGER TimeOut)
{
    if (ObjectCount == 0 || ObjectCount > MAXIMUM_WAIT_OBJECTS || !ObjectsArray)
        return STATUS_INVALID_PARAMETER;
    auto* HostArr = UcPtr(ObjectsArray);
    if (!HostArr)
        return STATUS_INVALID_PARAMETER;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return STATUS_INVALID_PARAMETER;

    uint64_t ScratchUc = UnicornMem::AllocatePoolWithTag(Uc, (size_t)ObjectCount * sizeof(PVOID), 'wMwZ');
    auto* ScratchHost = (PVOID*)UnicornMem::UcToHost(ScratchUc);
    if (!ScratchUc || !ScratchHost)
        return (NTSTATUS)0xC000009AL;

    for (ULONG I = 0; I < ObjectCount; ++I) {
        HANDLE H = HostArr[I];
        if (!H) {
            UnicornMem::FreePool(Uc, ScratchUc);
            return (NTSTATUS)0xC0000008L;
        }
        uint64_t Raw = (uint64_t)(uintptr_t)H;
        if (Raw >= 0xFFFF000000000000ULL || HandleManager::GetHandle((uintptr_t)H)) {
            ScratchHost[I] = (PVOID)H;
        } else if (uintptr_t MappedObj = HandleManager::GetKernelObject((uintptr_t)H)) {
            ScratchHost[I] = (PVOID)MappedObj;
        } else if (auto* ThrCtx = UnicornThread::FindByThreadId(Raw & ~0x8000000000000000ULL)) {
            ScratchHost[I] = (PVOID)(ThrCtx->EthreadUcAddr ? ThrCtx->EthreadUcAddr : Raw);
        } else {
            ScratchHost[I] = (PVOID)H;
        }
    }

    uint32_t Mode = 0;
    if (const auto* Eth = UnicornThread::GetCurrentEthread()) {
        Mode = (Eth->Tcb.PreviousMode & 1) ? 1u : 0u;
    }
    NTSTATUS St = h_KeWaitForMultipleObjects(
        ObjectCount, (PVOID*)ScratchUc, WaitType, Executive, Mode, Alertable, TimeOut, nullptr);
    UnicornMem::FreePool(Uc, ScratchUc);
    return St;
}
