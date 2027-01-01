#include "host/snapshot/kevlar_replay_dirty.h"

#include "core/exec/unicorn_backend.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/whp_partition.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

#include <Logger/Logger.h>
#include <shared_mutex>
#include <string>
#include <vector>

namespace KevlarSnapshot::detail {

namespace {

void OnPrimaryDirtyMemWrite(uc_engine*, uc_mem_type Type, uint64_t Address, int Size, int64_t, void*) {
    if (Type == UC_MEM_WRITE && Size > 0) {
        if (auto* Tracker = KevlarMem::GetActiveWriteHookTracker()) {
            Tracker->OnPreWrite(Address, static_cast<uint64_t>(Size));
        }
    }
}

bool ShouldTrackRegion(const MemoryRegion& R) {
    if (!R.HostPtr || R.Size == 0) return false;
    if (R.Name == "SentinelRange" || R.Name == "CfgStubs" || R.Name == "GDT" || R.Name == "IDT") return false;
    if (R.UcBase >= SENTINEL_BASE_UC && R.UcBase < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) return false;
    if (R.UcBase == CFG_STUB_PAGE_UC) return false;
    // Skip system modules mapped at SYSMOD_BASE_UC..+0x40000000 unless explicitly writable data isn't needed;
    // track driver image, pool arenas, kernel structs, stack, and replay usermode buffers.
    if (R.UcBase >= SYSMOD_BASE_UC && R.UcBase < SYSMOD_BASE_UC + 0x80000000ULL) {
        return false;
    }
    return (R.Perms & UC_PROT_WRITE) != 0u ||
           (R.UcBase >= DRIVER_BASE_UC && R.UcBase < DRIVER_BASE_UC + 0x10000000ULL);
}

void FlushTelemetry(const ReplayDirtyState& State) {
    if (State.Checkpoints == 0) return;
    const auto St = State.Tracker.GetStats();
    KevlarTelemetry::ReplayDirtyTelemetry T{};
    T.Checkpoints = State.Checkpoints;
    T.Restores = St.TotalRestores;
    T.PagesRestored = St.TotalPagesRestored;
    T.BytesRestored = St.TotalBytesRestored;
    T.ForkedPages = St.ForkedPages;
    T.TrackedPages = St.TrackedPages;
    KevlarTelemetry::SetReplayDirtyStats(T);
}

double ElapsedMsSince(const LARGE_INTEGER& T0, const LARGE_INTEGER& Freq) {
    LARGE_INTEGER T1;
    QueryPerformanceCounter(&T1);
    return (Freq.QuadPart > 0) ? ((double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart) : 0.0;
}

} // namespace

void ReplayDirtyState::NotifyHostPreWrite(uint64_t GuestAddr, uint64_t Size) {
    if (Active && Size > 0) {
        Tracker.OnPreWrite(GuestAddr, Size);
    }
}

void ReplayDirtyState::Cleanup(uc_engine* Uc) {
    FlushTelemetry(*this);
    if (KevlarMem::GetActiveWriteHookTracker() == &Tracker) {
        KevlarMem::SetActiveWriteHookTracker(nullptr);
    }
    if (PrimaryWriteHook != 0 && Uc) {
        uc_hook_del(Uc, PrimaryWriteHook);
        PrimaryWriteHook = 0;
    }
    Active = false;
    AutoReset = false;
}

bool TryHandleDirtyReplayOp(
    uc_engine* Uc,
    const std::string& Op,
    const MiniJson::Value& OpObj,
    const LARGE_INTEGER& Freq,
    ReplayDirtyState& State)
{
    if (Op != "checkpoint_state" && Op != "snapshot_state" &&
        Op != "restore_state" && Op != "dirty_page_stats") {
        return false;
    }

    LARGE_INTEGER T0;
    QueryPerformanceCounter(&T0);
    KevlarTelemetry::IoctlReplayRecord Rec;
    Rec.Op = Op;

    if (Op == "checkpoint_state" || Op == "snapshot_state") {
        if (KevlarMem::GetActiveWriteHookTracker() == &State.Tracker) {
            KevlarMem::SetActiveWriteHookTracker(nullptr);
        }
        if (State.PrimaryWriteHook != 0 && Uc) {
            uc_hook_del(Uc, State.PrimaryWriteHook);
            State.PrimaryWriteHook = 0;
        }
        State.Tracker.ClearAll();

        struct RegionCopy {
            uint64_t Base = 0;
            uint64_t Size = 0;
            void* HostPtr = nullptr;
            bool Exec = false;
        };
        std::vector<RegionCopy> Regions;
        {
            std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
            Regions.reserve(UnicornEmu::MappedRegions.size());
            for (const auto& R : UnicornEmu::MappedRegions) {
                if (ShouldTrackRegion(R)) {
                    Regions.push_back(RegionCopy{ R.UcBase, R.Size, R.HostPtr, (R.Perms & UC_PROT_EXEC) != 0u });
                }
            }
        }
        for (const auto& R : Regions) {
            (void)State.Tracker.AddSpan(R.Base, R.Size, R.HostPtr, R.Exec);
        }
        // Also register any standalone tracked allocations not already covered by MappedRegions.
        {
            std::shared_lock<std::shared_mutex> PLock(UnicornMem::PoolLock);
            for (const auto& [Base, Info] : UnicornMem::Allocations) {
                if (!Info.HostPtr || Info.Size == 0 || Info.PartOfSharedSlab) continue;
                if (Base >= SENTINEL_BASE_UC && Base < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) continue;
                if (Base == CFG_STUB_PAGE_UC) continue;
                if (Base >= SYSMOD_BASE_UC && Base < SYSMOD_BASE_UC + 0x80000000ULL) continue;
                if (Base == GDT_BASE_UC || Base == IDT_BASE_UC) continue;
                (void)State.Tracker.AddSpan(Base, Info.Size, Info.HostPtr, false);
            }
        }

        (void)KevlarBackend::ExportUnicornCpuState(Uc, State.SavedCpu);
        bool DummyFound = false;
        State.AutoReset = OpObj.GetBoolOrInt("auto_reset", false, DummyFound);
        State.Active = true;
        State.Checkpoints++;

        if (Uc) {
            using WriteHookFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
            static WriteHookFn WriteHookPtr = OnPrimaryDirtyMemWrite;
            uc_hook_add(Uc, &State.PrimaryWriteHook, UC_HOOK_MEM_WRITE, (void*)WriteHookPtr, nullptr, 1, 0);
        }
        if (KevlarGlobal::UseWhpBackend) {
            (void)State.Tracker.CaptureEagerBaseline();
            if (KevlarBackend::WhpNodeCoverage::Instance().IsArmed()) {
                KevlarBackend::WhpNodeCoverage::Instance().RegisterPristinePages(State.Tracker);
            }
            if (KevlarBackend::WhpInsnTraps::Instance().IsArmed()) {
                KevlarBackend::WhpInsnTraps::Instance().RegisterPristinePages(State.Tracker);
            }
            KevlarBackend::WhpSharedPartition::Instance().ClearDirtyBitmaps();
        }
        KevlarMem::SetActiveWriteHookTracker(&State.Tracker);

        const uint64_t TrackedPages = State.Tracker.GetTrackedPageCount();
        FlushTelemetry(State);
        Rec.Status = 0u;
        Rec.Information = TrackedPages;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = static_cast<uint32_t>(TrackedPages);
        Rec.ElapsedMs = ElapsedMsSince(T0, Freq);
        KevlarTelemetry::RecordIoctlReplay(Rec);
        Logger::Log("{GRN}[REPLAY] %s: tracked_pages=%llu auto_reset=%d{RESET}\n",
            Op.c_str(), (unsigned long long)TrackedPages, State.AutoReset ? 1 : 0);
        return true;
    }

    if (Op == "restore_state") {
        if (!State.Active) {
            Logger::Log("{YEL}[REPLAY] restore_state called with no active checkpoint{RESET}\n");
            Rec.Status = 0xC000000Du; // STATUS_INVALID_PARAMETER
            Rec.ElapsedMs = ElapsedMsSince(T0, Freq);
            KevlarTelemetry::RecordIoctlReplay(Rec);
            return true;
        }
        if (KevlarGlobal::UseWhpBackend) {
            KevlarBackend::WhpSharedPartition::Instance().QueryAndSyncDirtyPages(State.Tracker);
        }
        bool TouchedExec = false;
        const uint64_t Restored = State.Tracker.RestoreDirtyPages(&TouchedExec);
        if (TouchedExec && Uc) {
            KevlarBackend::UnicornBackend(Uc).FlushTlb();
        }
        bool DummyFound = false;
        const bool RestoreRegs = OpObj.GetBoolOrInt("restore_regs", false, DummyFound);
        if (RestoreRegs && Uc) {
            (void)KevlarBackend::ImportUnicornCpuState(Uc, State.SavedCpu);
        }
        FlushTelemetry(State);
        Rec.Status = 0u;
        Rec.Information = Restored;
        Rec.HasOutputU32 = true;
        Rec.OutputU32 = static_cast<uint32_t>(Restored);
        Rec.ElapsedMs = ElapsedMsSince(T0, Freq);
        KevlarTelemetry::RecordIoctlReplay(Rec);
        Logger::Log("{GRN}[REPLAY] restore_state: restored_pages=%llu touched_exec=%d restore_regs=%d{RESET}\n",
            (unsigned long long)Restored, TouchedExec ? 1 : 0, RestoreRegs ? 1 : 0);
        return true;
    }

    // dirty_page_stats
    if (KevlarGlobal::UseWhpBackend) {
        KevlarBackend::WhpSharedPartition::Instance().QueryAndSyncDirtyPages(State.Tracker);
    }
    const auto St = State.Tracker.GetStats();
    FlushTelemetry(State);
    Rec.Status = 0u;
    Rec.Information = St.TotalPagesRestored;
    Rec.HasOutputU32 = true;
    Rec.OutputU32 = static_cast<uint32_t>(St.CurrentDirtyPages);
    Rec.ElapsedMs = ElapsedMsSince(T0, Freq);
    KevlarTelemetry::RecordIoctlReplay(Rec);
    Logger::Log("{GRN}[REPLAY] dirty_page_stats: dirty=%llu tracked=%llu restores=%llu pages_restored=%llu{RESET}\n",
        (unsigned long long)St.CurrentDirtyPages,
        (unsigned long long)St.TrackedPages,
        (unsigned long long)St.TotalRestores,
        (unsigned long long)St.TotalPagesRestored);
    return true;
}

void MaybeAutoResetAfterOp(uc_engine* Uc, const std::string& Op, ReplayDirtyState& State) {
    if (!State.Active || !State.AutoReset) return;
    if (Op != "ioctl" && Op != "read" && Op != "write") return;
    if (KevlarGlobal::UseWhpBackend) {
        KevlarBackend::WhpSharedPartition::Instance().QueryAndSyncDirtyPages(State.Tracker);
    }
    bool TouchedExec = false;
    const uint64_t Restored = State.Tracker.RestoreDirtyPages(&TouchedExec);
    if (TouchedExec && Uc) {
        KevlarBackend::UnicornBackend(Uc).FlushTlb();
    }
    if (Restored > 0) {
        FlushTelemetry(State);
    }
}

} // namespace KevlarSnapshot::detail
