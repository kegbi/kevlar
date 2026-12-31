#include "include/common.h"
#include "ke_misc.h"
#include "api/nt/nt_query.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/process/unicorn_threading.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cstdio>
#include <intrin.h>
#include <mutex>
#include <ostream>
#include <unordered_map>
#include <vector>

namespace {

#pragma pack(push, 8)
struct KevlarGroupAffinity {
    KAFFINITY Mask;        // +0x00
    USHORT Group;          // +0x08
    USHORT Reserved[3];    // +0x0A
};
static_assert(sizeof(KevlarGroupAffinity) == 0x10, "x64 GROUP_AFFINITY must be 0x10 bytes");
#pragma pack(pop)

struct ThreadCpuAffinityState {
    bool Initialized = false;
    uint32_t OriginalUserCpu = 0;
    KAFFINITY UserMask = 0;
    bool HasSystemOverride = false;
    KAFFINITY SystemMask = 0;
    uint32_t ActiveCpu = 0;
};

struct BoundCallbackEntry {
    uint64_t HandleUc = 0;
    uint64_t RoutineUc = 0;
};

struct NmiCallbackEntry {
    uint64_t HandleUc = 0;
    uint64_t RoutineUc = 0;
    uint64_t ContextUc = 0;
};

std::mutex gAffinityLock;
std::unordered_map<uint64_t, ThreadCpuAffinityState> gThreadAffinityMap;

std::mutex gBoundCbLock;
std::vector<BoundCallbackEntry> gBoundCallbacks;

std::mutex gNmiCbLock;
std::vector<NmiCallbackEntry> gNmiCallbacks;

uc_engine* GetActiveAffinityEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

uint32_t ReadEngineCurrentCpu(uc_engine* Uc) {
    if (!Uc)
        return 0;
    uint64_t GsBase = 0;
    if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
        if (const auto* HostNum = (const uint32_t*)UnicornMem::UcToHost(GsBase + 0x1A4ULL)) {
            uint32_t Total = KevlarGlobal::GetVirtualProcessorCount();
            return (Total > 0) ? ((*HostNum) % Total) : 0u;
        }
    }
    return 0;
}

void ApplyCpuIndexToSingleEngine(uc_engine* TargetUc, uint32_t CpuIdx) {
    if (!TargetUc)
        return;
    uint64_t GsBase = 0;
    if (uc_reg_read(TargetUc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
        if (auto* KpcrHost = (uint8_t*)UnicornMem::UcToHost(GsBase)) {
            KpcrHost[0x52] = (uint8_t)CpuIdx;
            KpcrHost[0x184] = (uint8_t)CpuIdx;
            WriteLe<uint32_t>(KpcrHost + 0x1A4, static_cast<uint32_t>(CpuIdx));
            WriteLe<uint64_t>(KpcrHost + 0x248, static_cast<uint64_t>((1ULL << (CpuIdx & 63u))));
            KpcrHost[0x251] = (uint8_t)(CpuIdx & 63u);
            WriteLe<uint32_t>(KpcrHost + 0x254, static_cast<uint32_t>(CpuIdx));
        }
    }
    UnicornEmu::SetEngineMsrValue(TargetUc, 0xC0000103u, (uint64_t)CpuIdx);
    UnicornEmu::SetEngineMsrValue(TargetUc, 0x1Bu, (CpuIdx == 0u) ? 0xFEE00D00ULL : 0xFEE00C00ULL);
}

void ApplyCpuIndexToActiveEngine(uc_engine* Uc, uint64_t ThreadUc, uint32_t CpuIdx) {
    if (!Uc)
        return;
    uint32_t Total = KevlarGlobal::GetVirtualProcessorCount();
    if (Total == 0) Total = 1;
    CpuIdx %= Total;

    ApplyCpuIndexToSingleEngine(Uc, CpuIdx);

    uc_engine* BaseEngine = nullptr;
    if (auto* CurCtx = UnicornThread::GetCurrent()) {
        if (CurCtx->EthreadUcAddr == ThreadUc) {
            BaseEngine = CurCtx->Engine;
        }
    } else if (ThreadUc == ETHREAD_BASE_UC) {
        BaseEngine = UnicornEmu::PrimaryEngine;
    }
    if (BaseEngine && BaseEngine != Uc) {
        ApplyCpuIndexToSingleEngine(BaseEngine, CpuIdx);
    }
}

uint32_t PickCpuFromMask(KAFFINITY EffectiveMask, uint32_t PreferredCpu) {
    if (PreferredCpu < 64u && ((EffectiveMask >> PreferredCpu) & 1ULL) != 0ULL) {
        return PreferredCpu;
    }
    unsigned long FirstBit = 0;
    if (_BitScanForward64(&FirstBit, EffectiveMask)) {
        return (uint32_t)FirstBit;
    }
    return 0;
}

ThreadCpuAffinityState& GetOrInitThreadAffinityLocked(uint64_t ThreadUc, uc_engine* Uc) {
    auto& St = gThreadAffinityMap[ThreadUc];
    if (!St.Initialized) {
        St.Initialized = true;
        St.OriginalUserCpu = ReadEngineCurrentCpu(Uc);
        St.ActiveCpu = St.OriginalUserCpu;
        St.UserMask = h_KeQueryActiveProcessors();
        St.HasSystemOverride = false;
        St.SystemMask = 0;
    }
    return St;
}

} // namespace

KAFFINITY h_KeSetSystemAffinityThreadEx(KAFFINITY Affinity) {
    uc_engine* Uc = GetActiveAffinityEngine();
    const KAFFINITY ActiveMask = h_KeQueryActiveProcessors();
    const KAFFINITY EffectiveMask = Affinity & ActiveMask;
    if (!Uc || EffectiveMask == 0)
        return 0;

    const uint64_t ThreadUc = UnicornThread::GetCurrentEthreadUc();
    KAFFINITY PrevReturn = 0;
    uint32_t NewCpu = 0;
    {
        std::lock_guard<std::mutex> Guard(gAffinityLock);
        auto& St = GetOrInitThreadAffinityLocked(ThreadUc, Uc);
        const uint32_t CurCpu = ReadEngineCurrentCpu(Uc);
        if (!St.HasSystemOverride) {
            St.OriginalUserCpu = CurCpu;
            PrevReturn = 0; // WDK: 0 indicates the thread was running under its original user affinity
        } else {
            PrevReturn = St.SystemMask;
        }
        St.HasSystemOverride = true;
        St.SystemMask = EffectiveMask;
        NewCpu = PickCpuFromMask(EffectiveMask, CurCpu);
        St.ActiveCpu = NewCpu;
    }

    ApplyCpuIndexToActiveEngine(Uc, ThreadUc, NewCpu);
    Logger::Log("{CYN}\tKeSetSystemAffinityThreadEx: mask=0x%llx -> cpu=%u prev=0x%llx{RESET}\n",
        (unsigned long long)Affinity, NewCpu, (unsigned long long)PrevReturn);
    return PrevReturn;
}

void h_KeSetSystemAffinityThread(KAFFINITY Affinity) {
    (void)h_KeSetSystemAffinityThreadEx(Affinity);
}

void h_KeRevertToUserAffinityThreadEx(KAFFINITY Affinity) {
    uc_engine* Uc = GetActiveAffinityEngine();
    if (!Uc)
        return;

    const uint64_t ThreadUc = UnicornThread::GetCurrentEthreadUc();
    const KAFFINITY ActiveMask = h_KeQueryActiveProcessors();
    uint32_t RestoreCpu = 0;
    {
        std::lock_guard<std::mutex> Guard(gAffinityLock);
        auto& St = GetOrInitThreadAffinityLocked(ThreadUc, Uc);
        if (Affinity == 0 || (Affinity & ActiveMask) == 0) {
            St.HasSystemOverride = false;
            St.SystemMask = 0;
            RestoreCpu = St.OriginalUserCpu;
        } else {
            St.HasSystemOverride = true;
            St.SystemMask = Affinity & ActiveMask;
            RestoreCpu = PickCpuFromMask(St.SystemMask, St.OriginalUserCpu);
        }
        St.ActiveCpu = RestoreCpu;
    }

    ApplyCpuIndexToActiveEngine(Uc, ThreadUc, RestoreCpu);
    Logger::Log("{CYN}\tKeRevertToUserAffinityThreadEx: mask=0x%llx -> cpu=%u{RESET}\n",
        (unsigned long long)Affinity, RestoreCpu);
}

void h_KeRevertToUserAffinityThread() {
    h_KeRevertToUserAffinityThreadEx(0);
}

void h_KeSetSystemGroupAffinityThread(PVOID Affinity, PVOID PreviousAffinity) {
    if (!Affinity)
        return;
    const auto* HostAff = (const KevlarGroupAffinity*)UcPtr((KevlarGroupAffinity*)Affinity);
    if (!HostAff || HostAff->Group != 0 ||
        HostAff->Reserved[0] != 0 || HostAff->Reserved[1] != 0 || HostAff->Reserved[2] != 0) {
        return;
    }

    const KAFFINITY ActiveMask = h_KeQueryActiveProcessors();
    if ((HostAff->Mask & ActiveMask) == 0)
        return;

    KAFFINITY PrevSysMask = h_KeSetSystemAffinityThreadEx(HostAff->Mask);
    if (PreviousAffinity) {
        if (auto* HostPrev = (KevlarGroupAffinity*)UcPtr((KevlarGroupAffinity*)PreviousAffinity)) {
            memset(HostPrev, 0, sizeof(*HostPrev));
            HostPrev->Mask = PrevSysMask;
            HostPrev->Group = 0;
        }
    }
}

void h_KeRevertToUserGroupAffinityThread(PVOID PreviousAffinity) {
    if (!PreviousAffinity) {
        h_KeRevertToUserAffinityThreadEx(0);
        return;
    }
    const auto* HostPrev = (const KevlarGroupAffinity*)UcPtr((KevlarGroupAffinity*)PreviousAffinity);
    if (!HostPrev || HostPrev->Group != 0 ||
        HostPrev->Reserved[0] != 0 || HostPrev->Reserved[1] != 0 || HostPrev->Reserved[2] != 0) {
        return;
    }
    h_KeRevertToUserAffinityThreadEx(HostPrev->Mask);
}

USHORT h_KeQueryMaximumGroupCount() {
    return 1;
}

USHORT h_KeQueryActiveGroupCount() {
    return 1;
}

ULONG h_KeQueryMaximumProcessorCount() {
    return KevlarGlobal::GetVirtualProcessorCount();
}

ULONG h_KeQueryMaximumProcessorCountEx(USHORT GroupNumber) {
    if (GroupNumber == 0 || GroupNumber == 0xFFFFu /*ALL_PROCESSOR_GROUPS*/)
        return KevlarGlobal::GetVirtualProcessorCount();
    return 0;
}

KAFFINITY h_KeQueryGroupAffinity(USHORT GroupNumber) {
    return (GroupNumber == 0) ? h_KeQueryActiveProcessors() : 0ULL;
}

NTSTATUS h_KeQueryLogicalProcessorRelationship(
    PPROCESSOR_NUMBER ProcessorNumber, uint32_t RelationshipType, PVOID Information, PULONG Length)
{
    if (!Length)
        return STATUS_INVALID_PARAMETER;
    uint64_t ScopedMask = 0ULL;
    if (ProcessorNumber) {
        const auto* HostPn = (const PROCESSOR_NUMBER*)UcPtr(ProcessorNumber);
        if (!HostPn)
            return STATUS_INVALID_PARAMETER;
        const uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
        if (HostPn->Group != 0 || HostPn->Reserved != 0 || HostPn->Number >= CpuCnt || HostPn->Number >= 64u)
            return STATUS_INVALID_PARAMETER;
        ScopedMask = (1ULL << HostPn->Number);
    }
    ULONG GuestBufLen = 0;
    if (const auto* HostLen = (const ULONG*)UnicornMem::ResolveGuestToHost((uint64_t)Length)) {
        GuestBufLen = *HostLen;
    } else if (auto* Uc = GetActiveAffinityEngine()) {
        uc_mem_read(Uc, (uint64_t)Length, &GuestBufLen, sizeof(GuestBufLen));
    }
    return NtQueryDetail::QuerySyntheticLogicalProcessorRelationship(
        RelationshipType, ScopedMask, (uintptr_t)Information, GuestBufLen, Length);
}

PVOID h_KeRegisterBoundCallback(PVOID CallbackRoutine) {
    if (!CallbackRoutine)
        return nullptr;
    uc_engine* Uc = GetActiveAffinityEngine();
    if (!Uc)
        return nullptr;
    uint64_t HandleUc = UnicornMem::AllocatePoolWithTag(Uc, 24, 'bCeK');
    if (!HandleUc)
        return nullptr;
    if (auto* HostPtr = (uint64_t*)UnicornMem::UcToHost(HandleUc)) {
        HostPtr[0] = 0x424E4443424B564BULL; // 'KVKBCBND'
        HostPtr[1] = (uint64_t)CallbackRoutine;
        HostPtr[2] = 0;
    }
    {
        std::lock_guard<std::mutex> Guard(gBoundCbLock);
        gBoundCallbacks.push_back(BoundCallbackEntry{ HandleUc, (uint64_t)CallbackRoutine });
    }
    KevlarTelemetry::RecordCallback("BoundCallback", (uint64_t)CallbackRoutine, HandleUc, "registered");
    Logger::Log("{GRN}\tKeRegisterBoundCallback: fn=%p -> handle=0x%llx{RESET}\n", CallbackRoutine, HandleUc);
    return (PVOID)HandleUc;
}

NTSTATUS h_KeDeregisterBoundCallback(PVOID Handle) {
    // WDK / ntoskrnl!KeDeregisterBoundCallback returns STATUS_INVALID_HANDLE (0xC0000008) on invalid/unknown handle.
    if (!Handle)
        return (NTSTATUS)0xC0000008L;
    const uint64_t HandleUc = (uint64_t)Handle;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gBoundCbLock);
        for (auto It = gBoundCallbacks.begin(); It != gBoundCallbacks.end(); ++It) {
            if (It->HandleUc == HandleUc) {
                gBoundCallbacks.erase(It);
                Found = true;
                break;
            }
        }
    }
    if (!Found)
        return (NTSTATUS)0xC0000008L;
    if (UnicornMem::IsTracked(HandleUc)) {
        UnicornMem::FreePool(GetActiveAffinityEngine(), HandleUc);
    }
    Logger::Log("{CYN}\tKeDeregisterBoundCallback: handle=0x%llx -> STATUS_SUCCESS{RESET}\n", HandleUc);
    return STATUS_SUCCESS;
}

uint32_t KeDispatchBoundCallbacks() {
    std::vector<BoundCallbackEntry> Copy;
    {
        std::lock_guard<std::mutex> Guard(gBoundCbLock);
        if (gBoundCallbacks.empty())
            return 0; // BoundExceptionContinueSearch
        Copy = gBoundCallbacks;
    }

    for (const auto& Ent : Copy) {
        uint64_t RawRet = 0;
        if (!UnicornEmu::InvokeGuestFunction(Ent.RoutineUc, 0, 0, 0, 0, 0, &RawRet, 0 /*PASSIVE_LEVEL*/))
            continue;
        uint32_t Status = (uint32_t)RawRet;
        KevlarTelemetry::RecordCallback("BoundCallback", Ent.RoutineUc, Status, "executed");
        if (Status == 1u /*BoundExceptionHandled*/) {
            return 1u;
        }
        if (Status >= 2u /*BoundExceptionError*/) {
            return 2u;
        }
    }
    return 0u;
}

void KeExportBoundCallbacksSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gBoundCbLock);
    for (const auto& Ent : gBoundCallbacks) {
        char Buf[128] = {};
        snprintf(Buf, sizeof(Buf), "bound_cb\t0x%llx\t0x%llx\n",
            (unsigned long long)Ent.HandleUc, (unsigned long long)Ent.RoutineUc);
        Out << Buf;
    }
}

void KeImportBoundCallbackSnapshotRow(uint64_t HandleUc, uint64_t RoutineUc) {
    if (!HandleUc || !RoutineUc)
        return;
    std::lock_guard<std::mutex> Guard(gBoundCbLock);
    gBoundCallbacks.push_back(BoundCallbackEntry{ HandleUc, RoutineUc });
}

void KeResetAffinityAndBoundState() {
    {
        std::lock_guard<std::mutex> Guard(gAffinityLock);
        gThreadAffinityMap.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gBoundCbLock);
        gBoundCallbacks.clear();
    }
    {
        std::lock_guard<std::mutex> Guard(gNmiCbLock);
        gNmiCallbacks.clear();
    }
}

PVOID h_KeRegisterNmiCallback(PVOID CallbackRoutine, PVOID Context) {
    if (!CallbackRoutine)
        return nullptr;
    uc_engine* Uc = GetActiveAffinityEngine();
    if (!Uc)
        return nullptr;
    uint64_t HandleUc = UnicornMem::AllocatePoolWithTag(Uc, 24, 'mNeK');
    if (!HandleUc)
        return nullptr;
    if (auto* HostPtr = (uint64_t*)UnicornMem::UcToHost(HandleUc)) {
        HostPtr[0] = 0x4E4D4943424B564BULL; // 'KVKBIMN'
        HostPtr[1] = (uint64_t)CallbackRoutine;
        HostPtr[2] = (uint64_t)Context;
    }
    {
        std::lock_guard<std::mutex> Guard(gNmiCbLock);
        gNmiCallbacks.push_back(NmiCallbackEntry{ HandleUc, (uint64_t)CallbackRoutine, (uint64_t)Context });
    }
    KevlarTelemetry::RecordCallback("NmiCallback", (uint64_t)CallbackRoutine, HandleUc, "registered");
    Logger::Log("{GRN}\tKeRegisterNmiCallback: fn=%p ctx=%p -> handle=0x%llx{RESET}\n",
        CallbackRoutine, Context, HandleUc);
    return (PVOID)HandleUc;
}

NTSTATUS h_KeDeregisterNmiCallback(PVOID Handle) {
    if (!Handle)
        return (NTSTATUS)0xC0000008L;
    const uint64_t HandleUc = (uint64_t)Handle;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gNmiCbLock);
        for (auto It = gNmiCallbacks.begin(); It != gNmiCallbacks.end(); ++It) {
            if (It->HandleUc == HandleUc) {
                gNmiCallbacks.erase(It);
                Found = true;
                break;
            }
        }
    }
    if (!Found)
        return (NTSTATUS)0xC0000008L;
    if (UnicornMem::IsTracked(HandleUc)) {
        UnicornMem::FreePool(GetActiveAffinityEngine(), HandleUc);
    }
    Logger::Log("{CYN}\tKeDeregisterNmiCallback: handle=0x%llx -> STATUS_SUCCESS{RESET}\n", HandleUc);
    return STATUS_SUCCESS;
}

bool KeDispatchNmiCallbacks(bool InitialHandled, uint32_t* OutInvokedCount) {
    std::vector<NmiCallbackEntry> Copy;
    {
        std::lock_guard<std::mutex> Guard(gNmiCbLock);
        Copy = gNmiCallbacks;
    }
    bool Handled = InitialHandled;
    uint32_t Invoked = 0;
    for (const auto& Ent : Copy) {
        uint64_t RawRet = 0;
        if (!UnicornEmu::InvokeGuestFunction(
                Ent.RoutineUc, Ent.ContextUc, Handled ? 1ULL : 0ULL, 0, 0, 2, &RawRet, 15u /*HIGH_LEVEL*/)) {
            continue;
        }
        Invoked++;
        if ((RawRet & 0xFFu) != 0) Handled = true;
        KevlarTelemetry::RecordCallback("NmiCallback", Ent.RoutineUc, (uint32_t)(RawRet & 0xFFu), "executed");
    }
    if (OutInvokedCount) *OutInvokedCount = Invoked;
    return Handled;
}

void KeExportNmiCallbacksSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gNmiCbLock);
    for (const auto& Ent : gNmiCallbacks) {
        char Buf[160] = {};
        snprintf(Buf, sizeof(Buf), "nmi_cb\t0x%llx\t0x%llx\t0x%llx\n",
            (unsigned long long)Ent.HandleUc,
            (unsigned long long)Ent.RoutineUc,
            (unsigned long long)Ent.ContextUc);
        Out << Buf;
    }
}

void KeImportNmiCallbackSnapshotRow(uint64_t HandleUc, uint64_t RoutineUc, uint64_t ContextUc) {
    if (!HandleUc || !RoutineUc)
        return;
    std::lock_guard<std::mutex> Guard(gNmiCbLock);
    gNmiCallbacks.push_back(NmiCallbackEntry{ HandleUc, RoutineUc, ContextUc });
}
