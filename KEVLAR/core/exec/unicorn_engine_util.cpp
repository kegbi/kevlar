#include "include/unaligned_io.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/unicorn_backend.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/whp_partition.h"
#include "core/exec/instruction_emulator.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/dirty_page_tracker.h"
#include "core/memory/guest_page_tables.h"
#include "core/process/unicorn_threading.h"
#include "core/debug/gdb_stub.h"
#include "api/nt/nt_memory.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "host/providers/ntoskrnl_provider.h"
#include <Logger/Logger.h>
#include <algorithm>
#include <malloc.h>

namespace {
struct PooledCallbackEngine {
    uc_engine* Uc = nullptr;
    void* StackHost = nullptr;
    uint8_t* CallKpcr = nullptr;
    uint64_t StackBaseUc = 0;
    uint64_t CallKpcrUc = 0;
    uint64_t AlignedStackSize = 0;
    uint64_t EraseEpoch = 0;
    size_t SyncedRegions = 0;
    uint64_t ProtEpoch = 0;
    uint64_t Cr3Epoch = 0;
};
constexpr size_t kMaxPooledCallbackEngines = 4;
std::mutex gTransientEnginesMu;
std::unordered_map<uc_engine*, DWORD> gActiveTransientEngines;
std::vector<PooledCallbackEngine> gPooledCallbackEngines;

void DestroyPooledEngine(PooledCallbackEngine& P) {
    if (P.Uc) {
        GdbStub::DetachEngine(P.Uc);
        UnicornEmu::ClearEngineIrql(P.Uc);
        UnicornEmu::ClearEngineMsrs(P.Uc);
        GuestPageTables::InvalidateEngineSelfRefMappings(P.Uc, false);
        ProcessVmManager::DetachEngine(P.Uc);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_close(P.Uc);
        P.Uc = nullptr;
    }
    if (P.StackBaseUc || P.CallKpcrUc) {
        std::unique_lock<std::shared_mutex> RegGuard(UnicornEmu::RegionsLock);
        UnicornEmu::MappedRegions.erase(
            std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                [&](const MemoryRegion& R) {
                    return R.UcBase == P.StackBaseUc || R.UcBase == P.CallKpcrUc;
                }),
            UnicornEmu::MappedRegions.end());
        UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
        UnicornEmu::NotifyMappedRegionsMutated();
    }
    if (P.StackBaseUc) UnicornMem::Untrack(P.StackBaseUc);
    if (P.CallKpcrUc) UnicornMem::Untrack(P.CallKpcrUc);
    if (P.StackHost) {
        UnicornMem::QuarantineHostBuffer(nullptr, P.StackHost, P.AlignedStackSize);
        P.StackHost = nullptr;
    }
    if (P.CallKpcr) {
        UnicornMem::QuarantineHostBuffer(nullptr, P.CallKpcr, 0x10000);
        P.CallKpcr = nullptr;
    }
}
} // namespace

void UnicornEmu::DrainTransientEnginePool() {
    std::vector<PooledCallbackEngine> ToDestroy;
    {
        std::lock_guard<std::mutex> G(gTransientEnginesMu);
        ToDestroy.swap(gPooledCallbackEngines);
    }
    for (auto& P : ToDestroy) {
        DestroyPooledEngine(P);
    }
}

void UnicornEmu::StopAllActiveTransientEngines() {
    KevlarBackend::CancelAllActiveWhpBackends();
    std::lock_guard<std::mutex> G(gTransientEnginesMu);
    for (const auto& Entry : gActiveTransientEngines) {
        if (Entry.first) uc_emu_stop(Entry.first);
    }
}

void UnicornEmu::StopTransientEnginesForOsTid(DWORD OsTid) {
    if (OsTid == 0) return;
    KevlarBackend::CancelWhpBackendsForOsTid(OsTid);
    std::lock_guard<std::mutex> G(gTransientEnginesMu);
    for (const auto& Entry : gActiveTransientEngines) {
        if (Entry.first && Entry.second == OsTid) {
            uc_emu_stop(Entry.first);
        }
    }
}

uint64_t UnicornEmu::MapRegion(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, const char* Name) {
    uint64_t AlignedSize = (Size + 0xFFF) & ~0xFFFULL;

    uc_err Err = uc_mem_map(Uc, UcAddr, AlignedSize, Perms);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}MapRegion '%s' failed at 0x%llx size 0x%llx: %s{RESET}\n", Name, UcAddr, AlignedSize, uc_strerror(Err));
        return 0;
    }

    {
        std::unique_lock<std::shared_mutex> Guard(RegionsLock);
        MappedRegions.push_back({ UcAddr, AlignedSize, nullptr, std::string(Name), Perms });
        NotifyMappedRegionsMutated();
    }
    Logger::Log("{BLU}MapRegion '%s': 0x%llx (size=0x%llx){RESET}\n", Name, UcAddr, AlignedSize);
    return UcAddr;
}

uint64_t UnicornEmu::MapRegionPtr(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, void* HostPtr, const char* Name) {
    uint64_t AlignedSize = (Size + 0xFFF) & ~0xFFFULL;

    uc_err Err = uc_mem_map_ptr(Uc, UcAddr, AlignedSize, Perms, HostPtr);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}MapRegionPtr '%s' failed at 0x%llx size 0x%llx: %s{RESET}\n", Name, UcAddr, AlignedSize, uc_strerror(Err));
        return 0;
    }

    {
        std::unique_lock<std::shared_mutex> Guard(RegionsLock);
        MappedRegions.push_back({ UcAddr, AlignedSize, HostPtr, std::string(Name), Perms });
        NotifyMappedRegionsMutated();
    }
    Logger::Log("{BLU}MapRegionPtr '%s': 0x%llx -> host %p (size=0x%llx){RESET}\n", Name, UcAddr, HostPtr, AlignedSize);
    return UcAddr;
}

void UnicornEmu::StopEmulation(uc_engine* Uc) {
    uc_emu_stop(Uc);
}

std::string UnicornEmu::DisassembleAt(uc_engine* Uc, uint64_t Addr) {
    uint8_t Buf[15] = { 0 };
    uc_err Err = uc_mem_read(Uc, Addr, Buf, 15);
    if (Err != UC_ERR_OK)
        return "<unreadable>";

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus Status = ZydisDecoderDecodeFull(&Decoder, Buf, 15, &Instr, Operands);
    if (!ZYAN_SUCCESS(Status))
        return "<decode failed>";

    char FormattedBuf[256] = { 0 };
    ZydisFormatterFormatInstruction(&GlobalFormatter, &Instr, Operands,
        Instr.operand_count_visible, FormattedBuf, sizeof(FormattedBuf), Addr, ZYAN_NULL);

    return std::string(FormattedBuf);
}

namespace {
constexpr int kCallbackDrRegIds[8] = {
    UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
    UC_X86_REG_DR4, UC_X86_REG_DR5, UC_X86_REG_DR6, UC_X86_REG_DR7
};
} // namespace

UnicornEmu::GuestCallbackSession::GuestCallbackSession(
    uint8_t TargetIrql,
    uint32_t TargetCpu,
    uint64_t StackSize)
{
    if (KevlarGlobal::StopRequested || UnicornThread::IsCurrentForceAborted())
        return;

    CallerEngine = UnicornThread::GetCurrentEngine();
    if (!CallerEngine) CallerEngine = PrimaryEngine;

    EffectiveIrql = (TargetIrql == 0xFFu)
        ? GetEngineIrql(CallerEngine)
        : (uint8_t)(TargetIrql & 0xFu);

    uint64_t CallerGsBase = KPCR_BASE_UC;
    if (CallerEngine) {
        uint64_t TmpGs = 0;
        if (uc_reg_read(CallerEngine, UC_X86_REG_GS_BASE, &TmpGs) == UC_ERR_OK && TmpGs != 0)
            CallerGsBase = TmpGs;
    }

    uint32_t CallerCpu = 0;
    if (const auto* HostCpu = (const uint32_t*)UnicornMem::UcToHost(CallerGsBase + 0x1A4ULL)) {
        CallerCpu = *HostCpu;
    }
    uint32_t EffectiveCpu = (TargetCpu != 0xFFFFFFFFu) ? TargetCpu : CallerCpu;
    if (CallerEngine && EffectiveCpu == CallerCpu) {
        DrSyncEngine = CallerEngine;
    } else if (EffectiveCpu == 0u && PrimaryEngine && IsPrimaryEngineSafeOnCurrentThread()) {
        DrSyncEngine = PrimaryEngine;
    }

    uint64_t CallerEthreadUc = UnicornThread::GetCurrentEthreadUc();
    AlignedStackSize = ((StackSize < 0x10000ULL ? 0x10000ULL : StackSize) + 0xFFFULL) & ~0xFFFULL;

    PooledCallbackEngine Reused{};
    if (!GdbStub::IsActive() && AlignedStackSize == 0x40000ULL) {
        std::lock_guard<std::mutex> G(gTransientEnginesMu);
        const uint64_t CurErase = RegionsEraseEpoch.load(std::memory_order_acquire);
        while (!gPooledCallbackEngines.empty()) {
            PooledCallbackEngine Cand = gPooledCallbackEngines.back();
            gPooledCallbackEngines.pop_back();
            if (Cand.Uc && Cand.EraseEpoch == CurErase && Cand.AlignedStackSize == AlignedStackSize) {
                Reused = Cand;
                break;
            }
            // Release lock before destroying stale engine.
            gTransientEnginesMu.unlock();
            DestroyPooledEngine(Cand);
            gTransientEnginesMu.lock();
        }
    }

    if (Reused.Uc) {
        CallUc = Reused.Uc;
        StackHost = Reused.StackHost;
        CallKpcr = Reused.CallKpcr;
        StackBaseUc = Reused.StackBaseUc;
        CallKpcrUc = Reused.CallKpcrUc;
        memset(StackHost, 0, (size_t)AlignedStackSize);
        memset(CallKpcr, 0, 0x10000);
        // Sync any newly appended MappedRegions since last use.
        {
            std::shared_lock<std::shared_mutex> RegGuard(RegionsLock);
            for (size_t I = Reused.SyncedRegions; I < MappedRegions.size(); ++I) {
                const auto& Region = MappedRegions[I];
                if (Region.UcBase == StackBaseUc || Region.UcBase == CallKpcrUc || !Region.HostPtr)
                    continue;
                std::lock_guard<std::mutex> MapGuard(UcMapLock);
                uc_mem_map_ptr(CallUc, Region.UcBase, Region.Size, Region.Perms, Region.HostPtr);
                UnicornMem::ApplyProtectionOverridesToNewEngine(CallUc, Region.UcBase, Region.Size);
            }
        }
        // Reset GPRs/XMMs cleanly before reuse.
        uint64_t Zero = 0;
        static constexpr int kZeroGprs[16] = {
            UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
            UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_R8,
            UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11, UC_X86_REG_R12,
            UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15, UC_X86_REG_DR7
        };
        void* ZeroVals[16];
        for (int I = 0; I < 16; ++I) ZeroVals[I] = &Zero;
        uc_reg_write_batch(CallUc, const_cast<int*>(kZeroGprs), ZeroVals, 16);
        uint64_t Zmm[2] = { 0, 0 };
        for (int X = UC_X86_REG_XMM0; X <= UC_X86_REG_XMM15; ++X) {
            uc_reg_write(CallUc, X, Zmm);
        }
    } else {
        StackHost = _aligned_malloc((size_t)AlignedStackSize, 0x1000);
        CallKpcr = (uint8_t*)_aligned_malloc(0x10000, 0x1000);
        if (!StackHost || !CallKpcr) {
            if (StackHost) { _aligned_free(StackHost); StackHost = nullptr; }
            if (CallKpcr) { _aligned_free(CallKpcr); CallKpcr = nullptr; }
            return;
        }
        memset(StackHost, 0, (size_t)AlignedStackSize);
        memset(CallKpcr, 0, 0x10000);
    }

    if (const void* SrcKpcr = UnicornMem::UcToHost(CallerGsBase)) {
        memcpy(CallKpcr, SrcKpcr, 0x10000);
    } else if (KpcrBlock) {
        memcpy(CallKpcr, KpcrBlock, 0x10000);
    } else {
        memcpy(CallKpcr, &FakeKPCR, sizeof(_KPCR));
        size_t KprcbCopySize = (std::min)(sizeof(_KPRCB), (size_t)(0x10000 - 0x180));
        memcpy(CallKpcr + 0x180, &FakeCPU, KprcbCopySize);
    }

    if (!Reused.Uc) {
        std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
        StackBaseUc = UnicornThread::NextStackAddr;
        UnicornThread::NextStackAddr += AlignedStackSize + 0x1000ULL;
        CallKpcrUc = UnicornThread::NextEthreadAddr;
        UnicornThread::NextEthreadAddr += 0x10000ULL;
    }

    StackTopLimitUc = StackBaseUc + AlignedStackSize;
    WriteLe<uint64_t>(CallKpcr + 0x00, static_cast<uint64_t>(GDT_BASE_UC));
    WriteLe<uint64_t>(CallKpcr + 0x08, static_cast<uint64_t>(StackTopLimitUc));
    WriteLe<uint64_t>(CallKpcr + 0x10, static_cast<uint64_t>(StackBaseUc));
    WriteLe<uint64_t>(CallKpcr + 0x18, static_cast<uint64_t>(CallKpcrUc));
    WriteLe<uint64_t>(CallKpcr + 0x20, static_cast<uint64_t>(CallKpcrUc + 0x180ULL));
    WriteLe<uint64_t>(CallKpcr + 0x38, static_cast<uint64_t>(IDT_BASE_UC));
    CallKpcr[0x50] = EffectiveIrql;
    CallKpcr[0x52] = (uint8_t)EffectiveCpu;
    CallKpcr[0x184] = (uint8_t)EffectiveCpu;
    WriteLe<uint64_t>(CallKpcr + 0x188, static_cast<uint64_t>(CallerEthreadUc));
    WriteLe<uint64_t>(CallKpcr + 0x198, static_cast<uint64_t>(CallerEthreadUc));
    WriteLe<uint32_t>(CallKpcr + 0x1A4, static_cast<uint32_t>(EffectiveCpu));
    WriteLe<uint64_t>(CallKpcr + 0x1A8, static_cast<uint64_t>(StackTopLimitUc));
    WriteLe<uint64_t>(CallKpcr + 0x248, static_cast<uint64_t>((1ULL << (EffectiveCpu & 63u))));
    CallKpcr[0x251] = (uint8_t)EffectiveCpu;
    WriteLe<uint32_t>(CallKpcr + 0x254, static_cast<uint32_t>(EffectiveCpu));

    if (!Reused.Uc) {
        UnicornMem::TrackExisting(StackBaseUc, StackHost, AlignedStackSize, "CallStack");
        UnicornMem::TrackExisting(CallKpcrUc, CallKpcr, 0x10000, "CallKPCR");
        {
            std::unique_lock<std::shared_mutex> RegGuard(RegionsLock);
            MappedRegions.push_back({ StackBaseUc, AlignedStackSize, StackHost, "CallStack", UC_PROT_ALL });
            MappedRegions.push_back({ CallKpcrUc, 0x10000, CallKpcr, "CallKPCR", UC_PROT_ALL });
            NotifyMappedRegionsMutated();
        }

        CallUc = CreateEngine(kTransientTcgBufferSize);
        if (!CallUc) {
            {
                std::unique_lock<std::shared_mutex> RegGuard(RegionsLock);
                MappedRegions.erase(
                    std::remove_if(MappedRegions.begin(), MappedRegions.end(),
                        [&](const MemoryRegion& R) {
                            return R.UcBase == StackBaseUc || R.UcBase == CallKpcrUc;
                        }),
                    MappedRegions.end());
                RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
                NotifyMappedRegionsMutated();
            }
            UnicornMem::Untrack(StackBaseUc);
            UnicornMem::Untrack(CallKpcrUc);
            UnicornMem::QuarantineHostBuffer(nullptr, StackHost, AlignedStackSize);
            UnicornMem::QuarantineHostBuffer(nullptr, CallKpcr, 0x10000);
            StackHost = nullptr;
            CallKpcr = nullptr;
            return;
        }
    }

    uc_reg_write(CallUc, UC_X86_REG_GS_BASE, &CallKpcrUc);
    SetEngineIrql(CallUc, EffectiveIrql);
    SetEngineMsrValue(CallUc, 0xC0000103u, (uint64_t)EffectiveCpu);
    SetEngineMsrValue(CallUc, 0x1Bu, (EffectiveCpu == 0) ? 0xFEE00D00ULL : 0xFEE00C00ULL);
    if (CallerEngine) {
        uint32_t CallerMxCsr = 0x1F80u;
        if (uc_reg_read(CallerEngine, UC_X86_REG_MXCSR, &CallerMxCsr) == UC_ERR_OK) {
            uc_reg_write(CallUc, UC_X86_REG_MXCSR, &CallerMxCsr);
        }
        uint64_t CallerCr3 = 0;
        if (uc_reg_read(CallerEngine, UC_X86_REG_CR3, &CallerCr3) == UC_ERR_OK && CallerCr3 != 0) {
            uc_reg_write(CallUc, UC_X86_REG_CR3, &CallerCr3);
            if ((CallerCr3 & GuestPageTables::kPtePfnMask) != 0x1AD000ULL) {
                GuestPageTables::ApplyCr3OverridesToEngine(CallUc);
            }
        }
    }
    ProcessVmManager::MapActiveProcessVmToEngine(CallUc, ProcessVmManager::GetCurrentProcessSpaceUc());
    PreCallPteEpoch = GuestPageTables::GetCr3OverrideEpoch();
    SeenCr3Epoch = PreCallPteEpoch;
    SeenProtEpoch = UnicornMem::GetProtectionEpoch();
    if (DrSyncEngine) {
        for (int I = 0; I < 8; ++I) {
            uint64_t DrVal = 0;
            if (uc_reg_read(DrSyncEngine, kCallbackDrRegIds[I], &DrVal) == UC_ERR_OK) {
                uc_reg_write(CallUc, kCallbackDrRegIds[I], &DrVal);
            }
        }
    }
    {
        std::lock_guard<std::mutex> G(gTransientEnginesMu);
        gActiveTransientEngines[CallUc] = GetCurrentThreadId();
    }
    if (KevlarMem::GetActiveWriteHookTracker() != nullptr) {
        static auto OnSessionDirtyMemWrite = [](uc_engine*, uc_mem_type Type, uint64_t Address, int Size, int64_t, void*) {
            if (Type == UC_MEM_WRITE && Size > 0) {
                if (auto* Tracker = KevlarMem::GetActiveWriteHookTracker()) {
                    Tracker->OnPreWrite(Address, static_cast<uint64_t>(Size));
                }
            }
        };
        using WriteHookFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
        static WriteHookFn WriteHookPtr = OnSessionDirtyMemWrite;
        uc_hook_add(CallUc, &DirtyWriteHook, UC_HOOK_MEM_WRITE, (void*)WriteHookPtr, nullptr, 1, 0);
    }
}

uint8_t UnicornEmu::GuestCallbackSession::GetExitIrql() const {
    return CallUc ? GetEngineIrql(CallUc) : EffectiveIrql;
}

bool UnicornEmu::GuestCallbackSession::Call(
    uint64_t RoutineUc,
    uint64_t Arg1,
    uint64_t Arg2,
    uint64_t Arg3,
    uint64_t Arg4,
    int NumArgs,
    uint64_t* OutRax,
    uint64_t Arg5,
    uint64_t Arg6,
    uint64_t Arg7)
{
    auto IsCancelled = []() {
        return KevlarGlobal::StopRequested || UnicornThread::IsCurrentForceAborted();
    };
    if (!CallUc || !RoutineUc || IsCancelled())
        return false;

    if (UnicornMem::GetProtectionEpoch() != SeenProtEpoch) {
        UnicornMem::SyncEngineProtections(CallUc, SeenProtEpoch);
    }
    if (GuestPageTables::GetCr3OverrideEpoch() != SeenCr3Epoch) {
        GuestPageTables::SyncEngineCr3Overrides(CallUc, SeenCr3Epoch);
    }

    uint64_t Rsp = StackTopLimitUc - 0x108ULL;
    uint64_t RetAddr = SENTINEL_RET_ADDR;
    uc_mem_write(CallUc, Rsp, &RetAddr, 8);
    uc_reg_write(CallUc, UC_X86_REG_RSP, &Rsp);
    uint64_t Rflags = 0x10286ULL;
    uc_reg_write(CallUc, UC_X86_REG_RFLAGS, &Rflags);

    if (NumArgs >= 1) uc_reg_write(CallUc, UC_X86_REG_RCX, &Arg1);
    if (NumArgs >= 2) uc_reg_write(CallUc, UC_X86_REG_RDX, &Arg2);
    if (NumArgs >= 3) uc_reg_write(CallUc, UC_X86_REG_R8, &Arg3);
    if (NumArgs >= 4) uc_reg_write(CallUc, UC_X86_REG_R9, &Arg4);
    if (NumArgs >= 5) uc_mem_write(CallUc, Rsp + 0x28ULL, &Arg5, 8);
    if (NumArgs >= 6) uc_mem_write(CallUc, Rsp + 0x30ULL, &Arg6, 8);
    if (NumArgs >= 7) uc_mem_write(CallUc, Rsp + 0x38ULL, &Arg7, 8);

    PendingSehResume SavedResume = GetPendingSehResume();
    PendingSseFault SavedSse = GetPendingSseFault();
    InsnEmulator::PendingInsnFault SavedInsnFault = InsnEmulator::GetPendingInsnFault();
    SehDispatch::ScopedNestedContext NestedSeh;
    UnicornThread::ScopedEngineOverride EngineOverride(CallUc);

    GetPendingSehResume() = {};
    GetPendingSseFault() = {};
    InsnEmulator::GetPendingInsnFault() = {};

    uint64_t CurRip = RoutineUc;
    bool Ok = true;
    bool SkipUnicornLoop = false;

    if (KevlarGlobal::UseWhpBackend && !GdbStub::IsActive() &&
        ProcessVmManager::GetCurrentProcessSpaceUc() == 0 &&
        GuestPageTables::GetCr3OverrideEpoch() == 0 &&
        !IsCancelled()) {
        KevlarBackend::UnicornBackend UcBackend(CallUc);
        KevlarBackend::WhpBackend Whp(CallUc, KevlarGlobal::WhpAllowFallbackToUnicorn, /*PreferVp0=*/false);
        if (Whp.Initialize()) {
            KevlarBackend::GuestCpuState InitState{};
            if (UcBackend.ExportState(InitState) && Whp.ImportState(InitState)) {
                const auto Slice = Whp.RunSlice(CurRip, SENTINEL_RET_ADDR, 0, 0);
                KevlarBackend::GuestCpuState OutState{};
                if (Whp.ExportState(OutState)) {
                    UcBackend.ImportState(OutState);
                }
                if (auto* Tracker = KevlarMem::GetActiveWriteHookTracker()) {
                    KevlarBackend::WhpSharedPartition::Instance().QueryAndSyncDirtyPages(*Tracker);
                }
                if (Slice.Reason == KevlarBackend::RunExitReason::Completed) {
                    Ok = true;
                    SkipUnicornLoop = true;
                } else if (Slice.Reason == KevlarBackend::RunExitReason::Stopped || IsCancelled()) {
                    Ok = false;
                    SkipUnicornLoop = true;
                } else if (Slice.Reason == KevlarBackend::RunExitReason::SwitchToUnicorn &&
                           KevlarGlobal::WhpAllowFallbackToUnicorn) {
                    if (Slice.ExitRip != 0) CurRip = Slice.ExitRip;
                    KevlarTelemetry::IncrementBackendSwitches();
                    KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
                    KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
                } else {
                    Ok = false;
                    SkipUnicornLoop = true;
                }
            } else if (!KevlarGlobal::WhpAllowFallbackToUnicorn) {
                Ok = false;
                SkipUnicornLoop = true;
            }
        } else if (!KevlarGlobal::WhpAllowFallbackToUnicorn) {
            Ok = false;
            SkipUnicornLoop = true;
        }
    }

    if (!SkipUnicornLoop) {
        KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
        KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
    }

    for (; !SkipUnicornLoop;) {
        if (IsCancelled()) {
            Ok = false;
            break;
        }
        uc_err Err = UC_ERR_OK;
        {
            GdbStub::ScopedGuestExec GuestGuard(CallUc);
            Err = uc_emu_start(CallUc, CurRip, SENTINEL_RET_ADDR, 0, 0);
        }
        if (IsCancelled()) {
            Ok = false;
            break;
        }
        if (ConsumePendingSehResume(CallUc, CurRip)) {
            continue;
        }
        auto& SseFault = GetPendingSseFault();
        if (SseFault.Active) {
            SseFault.Active = false;
            uc_reg_write(CallUc, UC_X86_REG_RIP, &SseFault.FaultRip);
            if (SehDispatch::DispatchException(CallUc, SseFault.ExceptionCode, SseFault.MemAddr)) {
                uc_reg_read(CallUc, UC_X86_REG_RIP, &CurRip);
                continue;
            }
            if (GdbStub::IsActive()) {
                bool Redirected = false;
                uint64_t NewRip = 0;
                GdbStub::NotifyTrap(CallUc, SseFault.FaultRip, 11 /*SIGSEGV*/, &Redirected, &NewRip);
                if (Redirected && !IsCancelled()) {
                    ConsumePendingSehResume(CallUc, CurRip);
                    CurRip = NewRip;
                    continue;
                }
            }
            Ok = false;
            break;
        }
        if (Err == UC_ERR_INSN_INVALID) {
            uint64_t FaultRip = 0;
            uc_reg_read(CallUc, UC_X86_REG_RIP, &FaultRip);
            InsnEmulator::GetPendingInsnFault() = {};
            if (InsnEmulator::TryEmulate(CallUc, FaultRip)) {
                uc_reg_read(CallUc, UC_X86_REG_RIP, &CurRip);
                continue;
            }
            auto& InsnFault = InsnEmulator::GetPendingInsnFault();
            if (InsnFault.Active) {
                uint32_t Code = InsnFault.ExceptionCode;
                uint64_t Addr = InsnFault.FaultAddress;
                uint64_t Acc = InsnFault.AccessType;
                InsnFault = {};
                if (SehDispatch::DispatchException(CallUc, Code, Addr, Acc)) {
                    uc_reg_read(CallUc, UC_X86_REG_RIP, &CurRip);
                    continue;
                }
                if (GdbStub::IsActive()) {
                    uint8_t Sig = (Code == STATUS_SINGLE_STEP_EX || Code == STATUS_BREAKPOINT_EX)
                        ? 5u
                        : ((Code == STATUS_ILLEGAL_INSTRUCTION_EX || Code == STATUS_PRIVILEGED_INSTRUCTION) ? 4u : 11u);
                    bool Redirected = false;
                    uint64_t NewRip = 0;
                    GdbStub::NotifyTrap(CallUc, FaultRip, Sig, &Redirected, &NewRip);
                    if (Redirected && !IsCancelled()) {
                        ConsumePendingSehResume(CallUc, CurRip);
                        CurRip = NewRip;
                        continue;
                    }
                }
                Ok = false;
                break;
            }
            if (SehDispatch::DispatchException(CallUc, STATUS_ILLEGAL_INSTRUCTION_EX, 0)) {
                uc_reg_read(CallUc, UC_X86_REG_RIP, &CurRip);
                continue;
            }
            if (GdbStub::IsActive()) {
                bool Redirected = false;
                uint64_t NewRip = 0;
                GdbStub::NotifyTrap(CallUc, FaultRip, 4 /*SIGILL*/, &Redirected, &NewRip);
                if (Redirected && !IsCancelled()) {
                    ConsumePendingSehResume(CallUc, CurRip);
                    CurRip = NewRip;
                    continue;
                }
            }
        }
        if (Err != UC_ERR_OK) {
            Ok = false;
        }
        break;
    }

    if (OutRax) {
        uint64_t RaxVal = 0;
        uc_reg_read(CallUc, UC_X86_REG_RAX, &RaxVal);
        *OutRax = RaxVal;
    }

    GetPendingSehResume() = SavedResume;
    GetPendingSseFault() = SavedSse;
    InsnEmulator::GetPendingInsnFault() = SavedInsnFault;
    return Ok;
}

UnicornEmu::GuestCallbackSession::~GuestCallbackSession() {
    if (!CallUc)
        return;
    {
        std::lock_guard<std::mutex> G(gTransientEnginesMu);
        gActiveTransientEngines.erase(CallUc);
    }
    if (DirtyWriteHook != 0) {
        uc_hook_del(CallUc, DirtyWriteHook);
        DirtyWriteHook = 0;
    }
    if (DrSyncEngine) {
        for (int I = 0; I < 8; ++I) {
            uint64_t DrVal = 0;
            if (uc_reg_read(CallUc, kCallbackDrRegIds[I], &DrVal) == UC_ERR_OK) {
                uc_reg_write(DrSyncEngine, kCallbackDrRegIds[I], &DrVal);
            }
        }
    }
    if (CallerEngine && GuestPageTables::GetCr3OverrideEpoch() != PreCallPteEpoch) {
        GuestPageTables::ApplyCr3OverridesToEngine(CallerEngine);
    }

    GdbStub::DetachEngine(CallUc);
    ClearEngineIrql(CallUc);
    ClearEngineMsrs(CallUc);
    GuestPageTables::InvalidateEngineSelfRefMappings(CallUc, false);
    ProcessVmManager::DetachEngine(CallUc);

    bool Pooled = false;
    if (!KevlarGlobal::StopRequested &&
        !UnicornThread::IsCurrentForceAborted() &&
        !GdbStub::IsActive() &&
        AlignedStackSize == 0x40000ULL) {
        PooledCallbackEngine Slot;
        Slot.Uc = CallUc;
        Slot.StackHost = StackHost;
        Slot.CallKpcr = CallKpcr;
        Slot.StackBaseUc = StackBaseUc;
        Slot.CallKpcrUc = CallKpcrUc;
        Slot.AlignedStackSize = AlignedStackSize;
        Slot.EraseEpoch = RegionsEraseEpoch.load(std::memory_order_acquire);
        {
            std::shared_lock<std::shared_mutex> RegGuard(RegionsLock);
            Slot.SyncedRegions = MappedRegions.size();
        }
        Slot.ProtEpoch = SeenProtEpoch;
        Slot.Cr3Epoch = SeenCr3Epoch;
        std::lock_guard<std::mutex> G(gTransientEnginesMu);
        if (gPooledCallbackEngines.size() < kMaxPooledCallbackEngines) {
            gPooledCallbackEngines.push_back(Slot);
            Pooled = true;
        }
    }
    if (!Pooled) {
        {
            std::unique_lock<std::shared_mutex> RegGuard(RegionsLock);
            MappedRegions.erase(
                std::remove_if(MappedRegions.begin(), MappedRegions.end(),
                    [&](const MemoryRegion& R) {
                        return R.UcBase == StackBaseUc || R.UcBase == CallKpcrUc;
                    }),
                MappedRegions.end());
            RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
            NotifyMappedRegionsMutated();
        }
        UnicornMem::Untrack(StackBaseUc);
        UnicornMem::Untrack(CallKpcrUc);
        {
            std::lock_guard<std::mutex> MapGuard(UcMapLock);
            uc_close(CallUc);
        }
        if (StackHost) {
            UnicornMem::QuarantineHostBuffer(nullptr, StackHost, AlignedStackSize);
        }
        if (CallKpcr) {
            UnicornMem::QuarantineHostBuffer(nullptr, CallKpcr, 0x10000);
        }
    }
    CallUc = nullptr;
    StackHost = nullptr;
    CallKpcr = nullptr;
}

bool UnicornEmu::InvokeGuestFunction(
    uint64_t RoutineUc,
    uint64_t Arg1,
    uint64_t Arg2,
    uint64_t Arg3,
    uint64_t Arg4,
    int NumArgs,
    uint64_t* OutRax,
    uint8_t TargetIrql,
    uint32_t TargetCpu,
    uint64_t StackSize,
    uint64_t Arg5,
    uint64_t Arg6,
    uint8_t* OutExitIrql,
    uint64_t Arg7)
{
    if (!RoutineUc || KevlarGlobal::StopRequested)
        return false;
    GuestCallbackSession Session(TargetIrql, TargetCpu, StackSize);
    if (!Session.IsReady())
        return false;
    const bool Ok = Session.Call(RoutineUc, Arg1, Arg2, Arg3, Arg4, NumArgs, OutRax, Arg5, Arg6, Arg7);
    if (OutExitIrql) {
        *OutExitIrql = Session.GetExitIrql();
    }
    return Ok;
}
