#include "core/exec/whp_exit_fastpath.h"

#include "core/exec/whp_backend.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include "core/process/unicorn_threading.h"
#include "api/ke/ke_apc.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

#include <string_view>

namespace KevlarBackend::WhpExitFastpath {
namespace {

inline RunSliceResult MakeStopped(uint64_t Rip, const char* Detail) noexcept {
    RunSliceResult R{};
    R.Reason = RunExitReason::Stopped;
    R.ExitRip = Rip;
    R.Detail = Detail;
    return R;
}

bool RefreshProtectionsAndFlushIfNeeded(WhpBackend& B) {
    if (B.GetPtMgr().RefreshProtections()) {
        B.FlushTlb();
        return true;
    }
    return false;
}

} // namespace

bool SentinelNeedsFullFpDrSync(const StubEntry* Entry) noexcept {
    if (!Entry || Entry->LogCallstack) return true;
    const std::string_view N = Entry->Name;
    static constexpr std::string_view kFullSyncApis[] = {
        "KeSaveFloatingPointState", "KeRestoreFloatingPointState",
        "KeSaveExtendedProcessorState", "KeRestoreExtendedProcessorState",
        "KeIpiGenericCall", "RtlCaptureContext", "RtlCaptureContext2", "RtlRestoreContext",
        "RtlUnwind", "RtlUnwindEx", "RtlRaiseException", "RtlRaiseStatus",
        "ExRaiseStatus", "ExRaiseAccessViolation", "ExRaiseDatatypeMisalignment",
        "KeBugCheck", "KeBugCheckEx",
    };
    for (std::string_view A : kFullSyncApis) {
        if (N == A) return true;
    }
    return false;
}

bool TryFastSentinelCall(WhpBackend& B, uc_engine* Uc, const StubEntry* Entry, uint8_t ExitCr8) {
    if (!Entry || UnicornEmu::DiagnosticHooksEnabled || Entry->LogCallstack || KeHasPendingKernelApcsFast())
        return false;
    const std::string_view N = Entry->Name;
    const bool IsIrqlGet = (N == "KeGetCurrentIrql");
    const bool IsThreadGet = (N == "KeGetCurrentThread" || N == "PsGetCurrentThread");
    const bool IsTimeInc = (N == "KeQueryTimeIncrement");
    const bool IsRaiseDpc = (N == "KeRaiseIrqlToDpcLevel");
    const bool IsRaise = (N == "KfRaiseIrql" || IsRaiseDpc);
    const bool IsLower = (N == "KeLowerIrql" || N == "KfLowerIrql");
    const bool IsQpc = (N == "KeQueryPerformanceCounter");
    if (!IsIrqlGet && !IsThreadGet && !IsTimeInc && !IsRaise && !IsLower && !IsQpc) return false;

    auto PopAndRecord = [&](uint64_t Rsp, uint64_t& RetAddr) -> bool {
        if (!B.ReadU64Fast(Rsp, RetAddr)) return false;
        const uint64_t CallerRva = (RetAddr >= DRIVER_BASE_UC && RetAddr < DRIVER_BASE_UC + 0x10000000ULL)
            ? (RetAddr - DRIVER_BASE_UC) : 0ULL;
        KevlarTelemetry::RecordApi(Entry->Name.c_str(), CallerRva, Entry->IsUnimplStub);
        return true;
    };
    auto RetRax = [&](uint64_t Rax, uint64_t Rsp, uint64_t RetAddr) {
        WHV_REGISTER_NAME W[3] = { WHvX64RegisterRax, WHvX64RegisterRsp, WHvX64RegisterRip };
        WHV_REGISTER_VALUE V[3]{};
        V[0].Reg64 = Rax; V[1].Reg64 = Rsp + 8ULL; V[2].Reg64 = RetAddr;
        B.SetVpRegs(W, 3, V);
    };

    uint64_t RetAddr = 0;
    if (IsIrqlGet || IsThreadGet || IsTimeInc) {
        uint64_t Rsp = 0;
        if (!B.GetVpU64(WHvX64RegisterRsp, Rsp) || !PopAndRecord(Rsp, RetAddr)) return false;
        const uint64_t Val = IsIrqlGet
            ? static_cast<uint64_t>(ExitCr8 & 0xFu)
            : (IsThreadGet ? UnicornThread::GetCurrentEthreadUc() : 156250ULL);
        RetRax(Val, Rsp, RetAddr);
        return true;
    }
    if (IsRaiseDpc) {
        uint64_t Rsp = 0;
        if (!B.GetVpU64(WHvX64RegisterRsp, Rsp) || !PopAndRecord(Rsp, RetAddr)) return false;
        UnicornEmu::SetEngineIrql(Uc, 2u);
        WHV_REGISTER_NAME W[4] = { WHvX64RegisterRax, WHvX64RegisterCr8, WHvX64RegisterRsp, WHvX64RegisterRip };
        WHV_REGISTER_VALUE WV[4]{};
        WV[0].Reg64 = ExitCr8 & 0xFu; WV[1].Reg64 = 2ULL; WV[2].Reg64 = Rsp + 8ULL; WV[3].Reg64 = RetAddr;
        B.SetVpRegs(W, 4, WV);
        return true;
    }
    WHV_REGISTER_NAME R[2] = { WHvX64RegisterRcx, WHvX64RegisterRsp };
    WHV_REGISTER_VALUE RV[2]{};
    if (!B.GetVpRegs(R, 2, RV) || !PopAndRecord(RV[1].Reg64, RetAddr)) return false;
    if (IsRaise) {
        const uint8_t NewIrql = static_cast<uint8_t>(RV[0].Reg64 & 0xFFu);
        UnicornEmu::SetEngineIrql(Uc, NewIrql);
        WHV_REGISTER_NAME W[4] = { WHvX64RegisterRax, WHvX64RegisterCr8, WHvX64RegisterRsp, WHvX64RegisterRip };
        WHV_REGISTER_VALUE WV[4]{};
        WV[0].Reg64 = ExitCr8 & 0xFu; WV[1].Reg64 = NewIrql; WV[2].Reg64 = RV[1].Reg64 + 8ULL; WV[3].Reg64 = RetAddr;
        B.SetVpRegs(W, 4, WV);
        return true;
    }
    if (IsLower) {
        const uint8_t NewIrql = static_cast<uint8_t>(RV[0].Reg64 & 0xFFu);
        UnicornEmu::SetEngineIrql(Uc, NewIrql);
        WHV_REGISTER_NAME W[3] = { WHvX64RegisterCr8, WHvX64RegisterRsp, WHvX64RegisterRip };
        WHV_REGISTER_VALUE WV[3]{};
        WV[0].Reg64 = NewIrql; WV[1].Reg64 = RV[1].Reg64 + 8ULL; WV[2].Reg64 = RetAddr;
        B.SetVpRegs(W, 3, WV);
        return true;
    }
    if (RV[0].Reg64 != 0) {
        const int64_t Freq = GetVirtualQpcHz();
        B.WriteMem(RV[0].Reg64, &Freq, sizeof(Freq));
    }
    RetRax(static_cast<uint64_t>(GetVirtualQpcCounter()), RV[1].Reg64, RetAddr);
    return true;
}

bool TryBounceStepOnShadowUc(WhpBackend& B, uint64_t Rip, bool IsRepIo, bool& OutHandled, RunSliceResult& OutStop) {
    OutHandled = false;
    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) return false;
    if (!B.SyncFullStateToShadow(Rip)) return false;
    GuestPageTables::ApplyCr3OverridesToEngine(Uc);

    uint64_t PreRcx = 0;
    if (IsRepIo) uc_reg_read(Uc, UC_X86_REG_RCX, &PreRcx);

    const uc_err Err = uc_emu_start(Uc, Rip, 0, 0, 1);
    const bool FlushedPt = GuestPageTables::FlushPendingWriteThrough(Uc);
    B.SyncRegions();
    RefreshProtectionsAndFlushIfNeeded(B);
    if (B.SyncTlbEpochIfNeeded() || FlushedPt) {
        B.FlushTlb();
    }

    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        B.SyncFullStateFromShadow(true);
        OutStop = MakeStopped(Rip, "bounce_step_stop");
        OutHandled = true;
        return true;
    }
    uint64_t ResumeRip = 0;
    if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
        B.SyncFullStateFromShadow(false);
        B.SetVpU64(WHvX64RegisterRip, ResumeRip);
        OutHandled = true;
        return false;
    }
    if (SehDispatch::IsPendingFilterDispatch()) {
        B.SyncFullStateFromShadow(true);
        OutHandled = true;
        return false;
    }
    if (Err != UC_ERR_OK) return false;

    uint64_t PostRip = Rip;
    uc_reg_read(Uc, UC_X86_REG_RIP, &PostRip);
    if (PostRip == Rip) {
        if (!IsRepIo) return false;
        uint64_t PostRcx = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &PostRcx);
        if (PostRcx == PreRcx) return false;
    }
    B.SyncFullStateFromShadow(true);
    OutHandled = true;
    return false;
}

bool TryHandleInvlpgTrap(WhpBackend& B, uint64_t TrapRip, const InsnTrapSite& Site) {
    uint64_t TargetVa = static_cast<uint64_t>(Site.Disp);
    if (Site.BaseGpr == 0xFEu) {
        TargetVa += TrapRip + Site.InsLen;
    } else if (Site.BaseGpr < 16u) {
        uint64_t BaseVal = 0;
        if (!B.GetVpU64(WhpBackend::GprRegName(Site.BaseGpr), BaseVal)) return false;
        TargetVa += BaseVal;
    }
    if (Site.IndexGpr < 16u && Site.Scale != 0u) {
        uint64_t IdxVal = 0;
        if (!B.GetVpU64(WhpBackend::GprRegName(Site.IndexGpr), IdxVal)) return false;
        TargetVa += IdxVal * static_cast<uint64_t>(Site.Scale);
    }
    if (uc_engine* Uc = B.GetShadowUc()) {
        GuestPageTables::SyncEnginePageFromGuestPte(Uc, TargetVa);
    }
    B.SyncTlbEpochIfNeeded();
    B.FlushTlb();
    B.SetVpU64(WHvX64RegisterRip, TrapRip + Site.InsLen);
    return true;
}

bool TryHandleDemandPteOverrideFault(WhpBackend& B, uint64_t FaultAddr, uint64_t ErrCode) {
    uc_engine* Uc = B.GetShadowUc();
    if (!Uc || !GuestPageTables::HasAnyCr3Overrides()) return false;
    bool Blocked = false;
    uint32_t Perms = 0;
    void* HostPage = GuestPageTables::ResolveEnginePteOverrideHostPtr(Uc, FaultAddr & ~0xFFFULL, Blocked, &Perms);
    if (Blocked || !HostPage) return false;
    if ((ErrCode & 2ULL) != 0 && (Perms & UC_PROT_WRITE) == 0) return false;
    if ((ErrCode & 16ULL) != 0 && (Perms & UC_PROT_EXEC) == 0) return false;
    NotifyWhpPageOverride(FaultAddr & ~0xFFFULL, true, HostPage, Perms);
    B.SyncTlbEpochIfNeeded();
    B.FlushTlb();
    return true;
}

} // namespace KevlarBackend::WhpExitFastpath
