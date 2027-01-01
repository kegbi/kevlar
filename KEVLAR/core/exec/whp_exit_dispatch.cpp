#include "core/exec/whp_exit_dispatch.h"

#include "core/exec/whp_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/instruction_emulator.h"
#include "core/exec/timing_spoof.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "api/nt/nt_memory.h"
#include "api/ke/ke_apc.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>

#include <cstring>
#include <string_view>

namespace KevlarBackend::WhpExitDispatch {
namespace {

inline uint64_t GetEffectiveInsLen(const WHV_RUN_VP_EXIT_CONTEXT& Ex, uint64_t Fallback) noexcept {
    return Ex.VpContext.InstructionLength ? static_cast<uint64_t>(Ex.VpContext.InstructionLength) : Fallback;
}

inline RunSliceResult MakeResult(RunExitReason Reason, uint64_t Rip, uint32_t RawErr = 0, const char* Detail = nullptr) noexcept {
    RunSliceResult R{};
    R.Reason = Reason;
    R.ExitRip = Rip;
    R.RawErrorCode = RawErr;
    R.Detail = Detail;
    return R;
}

RunSliceResult SwitchOrError(WhpBackend& B, uint64_t Rip, RunExitReason FallbackErr, uint32_t RawErr, const char* Reason) {
    B.SetLastSwitchReason(Reason);
    if (B.AllowUnicornFallback()) {
        return MakeResult(RunExitReason::SwitchToUnicorn, Rip, RawErr, Reason);
    }
    return MakeResult(FallbackErr, Rip, RawErr, Reason);
}

bool RefreshProtectionsAndFlushIfNeeded(WhpBackend& B) {
    if (B.GetPtMgr().RefreshProtections()) {
        B.FlushTlb();
        return true;
    }
    return false;
}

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

bool TryFastSentinelCall(WhpBackend& B, uc_engine* Uc, const StubEntry* Entry) {
    if (!Entry || UnicornEmu::DiagnosticHooksEnabled || Entry->LogCallstack || KeHasPendingKernelApcsFast())
        return false;
    const std::string_view N = Entry->Name;
    const bool IsIrqlGet = (N == "KeGetCurrentIrql");
    const bool IsThreadGet = (N == "KeGetCurrentThread" || N == "PsGetCurrentThread");
    const bool IsTimeInc = (N == "KeQueryTimeIncrement");
    const bool IsRaise = (N == "KfRaiseIrql" || N == "KeRaiseIrqlToDpcLevel");
    const bool IsLower = (N == "KeLowerIrql" || N == "KfLowerIrql");
    const bool IsQpc = (N == "KeQueryPerformanceCounter");
    if (!IsIrqlGet && !IsThreadGet && !IsTimeInc && !IsRaise && !IsLower && !IsQpc) return false;

    auto PopAndRecord = [&](uint64_t Rsp, uint64_t& RetAddr) -> bool {
        if (!B.ReadMem(Rsp, &RetAddr, 8)) return false;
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
    if (IsIrqlGet) {
        WHV_REGISTER_NAME R[2] = { WHvX64RegisterRsp, WHvX64RegisterCr8 };
        WHV_REGISTER_VALUE RV[2]{};
        if (!B.GetVpRegs(R, 2, RV) || !PopAndRecord(RV[0].Reg64, RetAddr)) return false;
        RetRax(RV[1].Reg64 & 0xFFULL, RV[0].Reg64, RetAddr);
        return true;
    }
    if (IsThreadGet || IsTimeInc) {
        uint64_t Rsp = 0;
        if (!B.GetVpU64(WHvX64RegisterRsp, Rsp) || !PopAndRecord(Rsp, RetAddr)) return false;
        RetRax(IsThreadGet ? UnicornThread::GetCurrentEthreadUc() : 156250ULL, Rsp, RetAddr);
        return true;
    }
    if (IsRaise) {
        WHV_REGISTER_NAME R[3] = { WHvX64RegisterRcx, WHvX64RegisterRsp, WHvX64RegisterCr8 };
        WHV_REGISTER_VALUE RV[3]{};
        if (!B.GetVpRegs(R, 3, RV) || !PopAndRecord(RV[1].Reg64, RetAddr)) return false;
        const uint8_t NewIrql = (N == "KeRaiseIrqlToDpcLevel") ? 2u : static_cast<uint8_t>(RV[0].Reg64 & 0xFFu);
        UnicornEmu::SetEngineIrql(Uc, NewIrql);
        WHV_REGISTER_NAME W[4] = { WHvX64RegisterRax, WHvX64RegisterCr8, WHvX64RegisterRsp, WHvX64RegisterRip };
        WHV_REGISTER_VALUE WV[4]{};
        WV[0].Reg64 = RV[2].Reg64 & 0xFFu; WV[1].Reg64 = NewIrql; WV[2].Reg64 = RV[1].Reg64 + 8ULL; WV[3].Reg64 = RetAddr;
        B.SetVpRegs(W, 4, WV);
        return true;
    }
    WHV_REGISTER_NAME R[2] = { WHvX64RegisterRcx, WHvX64RegisterRsp };
    WHV_REGISTER_VALUE RV[2]{};
    if (!B.GetVpRegs(R, 2, RV) || !PopAndRecord(RV[1].Reg64, RetAddr)) return false;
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
    GuestPageTables::FlushPendingWriteThrough(Uc);
    B.SyncRegions();
    RefreshProtectionsAndFlushIfNeeded(B);
    B.SyncTlbEpochIfNeeded();

    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        B.SyncFullStateFromShadow(true);
        OutStop = MakeResult(RunExitReason::Stopped, Rip, 0, "bounce_step_stop");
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

bool TryDispatchSoftwareIntFromIdt(WhpBackend& B, uint64_t EffGva, bool& OutHandled, RunSliceResult& OutStop) {
    OutHandled = false;
    uint8_t IdtBytes[4096] = {};
    if (!B.ReadMem(IDT_BASE_UC, IdtBytes, sizeof(IdtBytes))) return false;

    int MatchedVec = -1;
    for (int Vec = 0; Vec < 256; ++Vec) {
        const uint8_t* E = IdtBytes + Vec * 16;
        if ((E[5] & 0x80u) == 0) continue; // Not present
        uint16_t OffLo = 0, OffMid = 0;
        uint32_t OffHi = 0;
        std::memcpy(&OffLo, E + 0, 2);
        std::memcpy(&OffMid, E + 6, 2);
        std::memcpy(&OffHi, E + 8, 4);
        const uint64_t Handler = static_cast<uint64_t>(OffLo) |
                                 (static_cast<uint64_t>(OffMid) << 16) |
                                 (static_cast<uint64_t>(OffHi) << 32);
        if (Handler == EffGva) {
            MatchedVec = Vec;
            break;
        }
    }
    if (MatchedVec < 0) return false;

    uint64_t IntRsp = 0;
    if (!B.GetVpU64(WHvX64RegisterRsp, IntRsp)) return false;
    uint64_t Frame[5] = {};
    if (!B.ReadMem(IntRsp, Frame, sizeof(Frame))) return false;
    const uint64_t NextRip = Frame[0];
    const uint64_t OrigRflags = Frame[2] | 0x2ULL;
    const uint64_t OrigRsp = Frame[3];
    if (NextRip < 2) return false;
    uint8_t OpBytes[2] = {};
    if (!B.ReadMem(NextRip - 2, OpBytes, 2)) return false;
    if (OpBytes[0] != 0xCD || OpBytes[1] != static_cast<uint8_t>(MatchedVec)) return false;

    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutHandled = true;
        OutStop = SwitchOrError(B, NextRip - 2, RunExitReason::Exception, static_cast<uint32_t>(MatchedVec), "no_shadow_uc");
        return true;
    }

    WHV_REGISTER_NAME RestoreNames[3] = { WHvX64RegisterRsp, WHvX64RegisterRflags, WHvX64RegisterRip };
    WHV_REGISTER_VALUE RestoreVals[3]{};
    RestoreVals[0].Reg64 = OrigRsp;
    RestoreVals[1].Reg64 = OrigRflags;
    RestoreVals[2].Reg64 = NextRip;
    B.SetVpRegs(RestoreNames, 3, RestoreVals);

    if (!B.SyncFullStateToShadow(NextRip)) {
        OutHandled = true;
        OutStop = SwitchOrError(B, NextRip - 2, RunExitReason::Exception, static_cast<uint32_t>(MatchedVec), "shadow_sync_failed");
        return true;
    }

    UnicornEmu::Hooks::OnInterrupt(Uc, static_cast<uint32_t>(MatchedVec), nullptr);
    B.SyncRegions();
    RefreshProtectionsAndFlushIfNeeded(B);

    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        B.SyncFullStateFromShadow(true);
        OutHandled = true;
        OutStop = MakeResult(RunExitReason::Stopped, NextRip - 2, static_cast<uint32_t>(MatchedVec), "interrupt_stop");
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
    B.SyncFullStateFromShadow(true);
    OutHandled = true;
    return false;
}

bool HandleSentinelCall(WhpBackend& B, uint64_t EffGva, RunSliceResult& OutStop) {
    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "no_shadow_uc");
        return true;
    }
    // Fast-path inline CFG stubs without a shadow round-trip.
    if (EffGva == CFG_CHECK_STUB_UC) {
        uint64_t Rsp = 0;
        if (B.GetVpU64(WHvX64RegisterRsp, Rsp)) {
            uint64_t RetAddr = 0;
            if (B.ReadMem(Rsp, &RetAddr, 8)) {
                B.SetVpU64(WHvX64RegisterRsp, Rsp + 8);
                B.SetVpU64(WHvX64RegisterRip, RetAddr);
                return false;
            }
        }
    } else if (EffGva == CFG_DISPATCH_STUB_UC) {
        uint64_t Rax = 0;
        if (B.GetVpU64(WHvX64RegisterRax, Rax)) {
            B.SetVpU64(WHvX64RegisterRip, Rax);
            return false;
        }
    }

    // Emulate the 3-byte SEH trampoline natively (FF D0 = call rax; CC = int3) without Unicorn handoff.
    if (EffGva == EXCEPTION_TRAMPOLINE_UC) {
        uint64_t Rax = 0, Rsp = 0;
        if (B.GetVpU64(WHvX64RegisterRax, Rax) && B.GetVpU64(WHvX64RegisterRsp, Rsp)) {
            const uint64_t RetAddr = EXCEPTION_TRAMPOLINE_UC + 2ULL;
            Rsp -= 8ULL;
            if (B.WriteMem(Rsp, &RetAddr, 8)) {
                B.SetVpU64(WHvX64RegisterRsp, Rsp);
                B.SetVpU64(WHvX64RegisterRip, Rax);
                return false;
            }
        }
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Exception, 0, "seh_trampoline_failed");
        return true;
    }

    if (EffGva >= EXCEPTION_TRAMPOLINE_UC + 1ULL && EffGva <= EXCEPTION_TRAMPOLINE_UC + 4ULL &&
        SehDispatch::IsPendingFilterDispatch()) {
        if (!B.SyncFullStateToShadow(EffGva)) {
            OutStop = SwitchOrError(B, EffGva, RunExitReason::Exception, 3, "shadow_sync_failed");
            return true;
        }
        if (SehDispatch::CompleteFilterDispatch(Uc)) {
            B.SyncRegions();
            RefreshProtectionsAndFlushIfNeeded(B);
            uint64_t ResumeRip = 0;
            if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
                B.SyncFullStateFromShadow(false);
                B.SetVpU64(WHvX64RegisterRip, ResumeRip);
                return false;
            }
            B.SyncFullStateFromShadow(true);
            return false;
        }
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Exception, 3, "seh_filter_complete_failed");
        return true;
    }

    const StubEntry* Entry = UnicornEmu::LookupSentinelSlot(EffGva);
    if (TryFastSentinelCall(B, Uc, Entry)) {
        return false;
    }

    const bool NeedFullSync = SentinelNeedsFullFpDrSync(Entry);
    const bool SyncInOk = NeedFullSync ? B.SyncFullStateToShadow(EffGva) : B.SyncCoreRegsToShadow(EffGva);
    if (!SyncInOk) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "shadow_sync_failed");
        return true;
    }
    auto SyncOut = [&](bool SyncRip) {
        if (NeedFullSync) B.SyncFullStateFromShadow(SyncRip);
        else B.SyncCoreRegsFromShadow(SyncRip);
    };
    UnicornEmu::Hooks::OnSentinelExec(Uc, EffGva, 1, nullptr);
    B.SyncRegions();
    RefreshProtectionsAndFlushIfNeeded(B);

    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        SyncOut(true);
        OutStop = MakeResult(RunExitReason::Stopped, EffGva, 0, "stop_requested");
        return true;
    }

    uint64_t ResumeRip = 0;
    if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
        SyncOut(false);
        B.SetVpU64(WHvX64RegisterRip, ResumeRip);
        return false;
    }

    if (SehDispatch::IsPendingFilterDispatch()) {
        SyncOut(true);
        return false;
    }

    // OnSentinelExec only writes RAX on normal return and relies on Unicorn executing 0xC3 (RET).
    uint64_t ShadowRip = EffGva;
    uc_reg_read(Uc, UC_X86_REG_RIP, &ShadowRip);
    if (ShadowRip == EffGva) {
        uint64_t ShadowRsp = 0;
        uc_reg_read(Uc, UC_X86_REG_RSP, &ShadowRsp);
        uint64_t RetAddr = 0;
        if (!B.ReadMem(ShadowRsp, &RetAddr, 8)) {
            OutStop = SwitchOrError(B, EffGva, RunExitReason::MemoryFault, 0, "sentinel_ret_pop_failed");
            return true;
        }
        ShadowRsp += 8;
        uc_reg_write(Uc, UC_X86_REG_RSP, &ShadowRsp);
        uc_reg_write(Uc, UC_X86_REG_RIP, &RetAddr);
        ShadowRip = RetAddr;
    }

    // If a sentinel API (e.g., KeStackAttachProcess) switched logical CR3, hand off to Unicorn.
    uint64_t ShadowCr3 = 0;
    if (uc_reg_read(Uc, UC_X86_REG_CR3, &ShadowCr3) == UC_ERR_OK &&
        ShadowCr3 != 0 && ShadowCr3 != B.GetLogicalCr3()) {
        SyncOut(true);
        OutStop = SwitchOrError(B, ShadowRip, RunExitReason::Error, 0, "cr3_attach_changed");
        return true;
    }

    // Deliver pending kernel APCs after popping the sentinel return address so callbacks see caller RIP/RSP.
    if (!KevlarGlobal::StopRequested && !B.IsStopRequested() && KeHasPendingKernelApcsFast()) {
        uint64_t ShadowCr8 = 0;
        uc_reg_read(Uc, UC_X86_REG_CR8, &ShadowCr8);
        if (ShadowCr8 > 0) {
            // APC is deferred by IRQL/CR8; guest may lower CR8 inline (MOV CR8, 0 does not VM-exit on WHP).
            SyncOut(true);
            OutStop = SwitchOrError(B, ShadowRip, RunExitReason::Error, 0, "pending_apc_cr8_masked");
            return true;
        }
        KeDeliverPendingApcsForCurrentThread();
        B.SyncRegions();
        RefreshProtectionsAndFlushIfNeeded(B);
    }

    SyncOut(true);
    return false;
}

bool HandleSysModCall(WhpBackend& B, uint64_t EffGva, RunSliceResult& OutStop) {
    bool IntHandled = false;
    bool IntStop = TryDispatchSoftwareIntFromIdt(B, EffGva, IntHandled, OutStop);
    if (IntHandled) return IntStop;

    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "no_shadow_uc");
        return true;
    }
    if (!B.SyncFullStateToShadow(EffGva)) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "shadow_sync_failed");
        return true;
    }
    UnicornEmu::Hooks::OnSysModExec(Uc, EffGva, 1, nullptr);
    B.SyncRegions();
    RefreshProtectionsAndFlushIfNeeded(B);

    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        B.SyncFullStateFromShadow(true);
        OutStop = MakeResult(RunExitReason::Stopped, EffGva, 0, "stop_requested");
        return true;
    }

    uint64_t ResumeRip = 0;
    if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
        B.SyncFullStateFromShadow(false);
        B.SetVpU64(WHvX64RegisterRip, ResumeRip);
        return false;
    }

    uint64_t NewRip = EffGva;
    uc_reg_read(Uc, UC_X86_REG_RIP, &NewRip);
    B.SyncFullStateFromShadow(true);
    if (NewRip == EffGva) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::MemoryFault, 0, "sysmod_exec_unhooked");
        return true;
    }
    return false;
}

bool HandleMemoryAccessExit(WhpBackend& B, const WHV_RUN_VP_EXIT_CONTEXT& Ex, uint64_t UntilRip, RunSliceResult& OutStop) {
    const uint64_t Rip = Ex.VpContext.Rip;
    const auto Type = Ex.MemoryAccess.AccessInfo.AccessType;
    // Pre-D probe proved GvaValid can be 0 on execute exits; fall back to RIP, then GPA lookup.
    uint64_t EffGva = Ex.MemoryAccess.AccessInfo.GvaValid ? Ex.MemoryAccess.Gva : Rip;
    if (EffGva == 0) {
        B.GetPtMgr().LookupGpaToGva(Ex.MemoryAccess.Gpa, EffGva);
    }

    if (Type == WHvMemoryAccessExecute) {
        if (UntilRip != 0 && (EffGva == UntilRip || Rip == UntilRip)) {
            OutStop = MakeResult(RunExitReason::Completed, UntilRip);
            return true;
        }
        if (WhpGpaPageTableManager::IsSentinelGva(EffGva)) {
            return HandleSentinelCall(B, EffGva, OutStop);
        }
        if (WhpGpaPageTableManager::IsSysModGva(EffGva)) {
            return HandleSysModCall(B, EffGva, OutStop);
        }
        // Retry once in case a host allocation added a new executable region or another VP flushed TLB.
        if (B.SyncTlbEpochIfNeeded()) {
            return false;
        }
        B.SyncRegions();
        uint64_t Translated = 0;
        if (B.GetPtMgr().TranslateGva(EffGva, Translated)) {
            return false;
        }
        OutStop = SwitchOrError(B, Rip, RunExitReason::MemoryFault, static_cast<uint32_t>(Type), "ept_memory_fault");
        return true;
    }

    if (B.SyncTlbEpochIfNeeded()) {
        return false;
    }
    if (Type == WHvMemoryAccessWrite) {
        if (B.GetPtMgr().HandleRxWriteFault(
                B.GetApi(), B.GetPartition(), EffGva, Ex.MemoryAccess.Gpa, nullptr)) {
            return false;
        }
    }

    OutStop = SwitchOrError(B, Rip, RunExitReason::MemoryFault, static_cast<uint32_t>(Type), "ept_memory_fault");
    return true;
}

bool HandleMsrCommon(WhpBackend& B, bool IsWrite, uint64_t Rip, uint64_t InsLen, RunSliceResult& OutStop) {
    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::MsrAccess, 0, "no_shadow_uc");
        return true;
    }
    if (!B.SyncCoreRegsToShadow(Rip)) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::MsrAccess, 0, "shadow_sync_failed");
        return true;
    }
    if (IsWrite) UnicornEmu::Hooks::OnWrmsr(Uc, nullptr);
    else UnicornEmu::Hooks::OnRdmsr(Uc, nullptr);

    uint64_t ResumeRip = 0;
    if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
        B.SyncCoreRegsFromShadow(false);
        B.SetVpU64(WHvX64RegisterRip, ResumeRip);
        return false;
    }

    if (!IsWrite) {
        uint64_t Rax = 0, Rdx = 0;
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        WHV_REGISTER_NAME Names[3] = { WHvX64RegisterRax, WHvX64RegisterRdx, WHvX64RegisterRip };
        WHV_REGISTER_VALUE Vals[3]{};
        Vals[0].Reg64 = Rax;
        Vals[1].Reg64 = Rdx;
        Vals[2].Reg64 = Rip + InsLen;
        B.SetVpRegs(Names, 3, Vals);
    } else {
        uint64_t Rcx = 0, Rax = 0, Rdx = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        const uint32_t MsrId = static_cast<uint32_t>(Rcx);
        const uint64_t MsrVal = (Rax & 0xFFFFFFFFULL) | (Rdx << 32);
        switch (MsrId) {
        case 0xC0000081u: B.SetVpU64(WHvX64RegisterStar, MsrVal); break;
        case 0xC0000082u: B.SetVpU64(WHvX64RegisterLstar, MsrVal); break;
        case 0xC0000083u: B.SetVpU64(WHvX64RegisterCstar, MsrVal); break;
        case 0xC0000084u: B.SetVpU64(WHvX64RegisterSfmask, MsrVal); break;
        case 0xC0000102u: B.SetVpU64(WHvX64RegisterKernelGsBase, MsrVal); break;
        case 0xC0000103u: B.SetVpU64(WHvX64RegisterTscAux, MsrVal); break;
        case 0x277u:      B.SetVpU64(WHvX64RegisterPat, MsrVal); break;
        default: break;
        }
        B.SetVpU64(WHvX64RegisterRip, Rip + InsLen);
    }
    return false;
}

bool HandleCpuidExit(WhpBackend& B, const WHV_RUN_VP_EXIT_CONTEXT& Ex, RunSliceResult& OutStop) {
    uc_engine* Uc = B.GetShadowUc();
    const uint64_t Rip = Ex.VpContext.Rip;
    const uint64_t InsLen = GetEffectiveInsLen(Ex, 2);
    if (!Uc) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::Cpuid, 0, "no_shadow_uc");
        return true;
    }
    // Use RAX/RCX directly from the WHP exit context instead of syncing all 22 core registers.
    uint64_t InRax = Ex.CpuidAccess.Rax;
    uint64_t InRcx = Ex.CpuidAccess.Rcx;
    uint64_t InRip = Rip;
    uc_reg_write(Uc, UC_X86_REG_RAX, &InRax);
    uc_reg_write(Uc, UC_X86_REG_RCX, &InRcx);
    uc_reg_write(Uc, UC_X86_REG_RIP, &InRip);
    if (KevlarGlobal::GetVirtualProcessorCount() > 1) {
        WHV_REGISTER_NAME GsName = WHvX64RegisterGs;
        WHV_REGISTER_VALUE GsVal{};
        if (B.GetVpRegs(&GsName, 1, &GsVal)) {
            uint64_t GsBase = GsVal.Segment.Base;
            uc_reg_write(Uc, UC_X86_REG_GS_BASE, &GsBase);
        }
    }
    UnicornEmu::Hooks::OnCpuid(Uc, nullptr);
    uint64_t Rax = 0, Rbx = 0, Rcx = 0, Rdx = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
    uc_reg_read(Uc, UC_X86_REG_RBX, &Rbx);
    uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
    uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
    WHV_REGISTER_NAME Names[5] = {
        WHvX64RegisterRax, WHvX64RegisterRbx, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRip
    };
    WHV_REGISTER_VALUE Vals[5]{};
    Vals[0].Reg64 = Rax; Vals[1].Reg64 = Rbx; Vals[2].Reg64 = Rcx; Vals[3].Reg64 = Rdx;
    Vals[4].Reg64 = Rip + InsLen;
    B.SetVpRegs(Names, 5, Vals);
    return false;
}

bool HandleRdtscExit(WhpBackend& B, const WHV_RUN_VP_EXIT_CONTEXT& Ex, RunSliceResult& OutStop) {
    uc_engine* Uc = B.GetShadowUc();
    const uint64_t Rip = Ex.VpContext.Rip;
    const bool IsRdtscp = (Ex.ReadTsc.RdtscInfo.IsRdtscp != 0);
    const uint64_t InsLen = GetEffectiveInsLen(Ex, IsRdtscp ? 3 : 2);
    if (!Uc) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::Rdtsc, 0, "no_shadow_uc");
        return true;
    }
    // OnRdtsc only reads RIP (for logging/diagnostics); avoid full 22-reg GetVpRegs sync.
    uint64_t InRip = Rip;
    uc_reg_write(Uc, UC_X86_REG_RIP, &InRip);
    UnicornEmu::Hooks::OnRdtsc(Uc, IsRdtscp ? reinterpret_cast<void*>(1) : nullptr);
    uint64_t Rax = 0, Rdx = 0, Rcx = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
    uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
    if (IsRdtscp) {
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        WHV_REGISTER_NAME Names[4] = { WHvX64RegisterRax, WHvX64RegisterRdx, WHvX64RegisterRcx, WHvX64RegisterRip };
        WHV_REGISTER_VALUE Vals[4]{};
        Vals[0].Reg64 = Rax; Vals[1].Reg64 = Rdx; Vals[2].Reg64 = Rcx; Vals[3].Reg64 = Rip + InsLen;
        B.SetVpRegs(Names, 4, Vals);
    } else {
        WHV_REGISTER_NAME Names[3] = { WHvX64RegisterRax, WHvX64RegisterRdx, WHvX64RegisterRip };
        WHV_REGISTER_VALUE Vals[3]{};
        Vals[0].Reg64 = Rax; Vals[1].Reg64 = Rdx; Vals[2].Reg64 = Rip + InsLen;
        B.SetVpRegs(Names, 3, Vals);
    }
    return false;
}

bool HandleIoPortExit(WhpBackend& B, const WHV_RUN_VP_EXIT_CONTEXT& Ex, RunSliceResult& OutStop) {
    const uint64_t Rip = Ex.VpContext.Rip;
    const auto& Io = Ex.IoPortAccess;
    if (Io.AccessInfo.StringOp || Io.AccessInfo.RepPrefix) {
        bool Handled = false;
        const bool Stop = TryBounceStepOnShadowUc(B, Rip, /*IsRepIo=*/true, Handled, OutStop);
        if (Handled) return Stop;
        OutStop = SwitchOrError(B, Rip, RunExitReason::IoPort, Io.PortNumber, "io_string_op");
        return true;
    }
    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::IoPort, Io.PortNumber, "no_shadow_uc");
        return true;
    }
    const int Size = static_cast<int>(Io.AccessInfo.AccessSize);
    const uint32_t Port = Io.PortNumber;
    const uint64_t InsLen = GetEffectiveInsLen(Ex, 1);

    B.SyncCoreRegsToShadow(Rip);
    if (Io.AccessInfo.IsWrite) {
        uint32_t Val = static_cast<uint32_t>(Io.Rax);
        if (Size == 1) Val &= 0xFFu;
        else if (Size == 2) Val &= 0xFFFFu;
        UnicornEmu::Hooks::OnOut(Uc, Port, Size, Val, nullptr);
        B.SetVpU64(WHvX64RegisterRip, Rip + InsLen);
    } else {
        const uint32_t InVal = UnicornEmu::Hooks::OnIn(Uc, Port, Size, nullptr);
        uint64_t NewRax = Io.Rax;
        if (Size == 1) NewRax = (Io.Rax & ~0xFFULL) | (InVal & 0xFFULL);
        else if (Size == 2) NewRax = (Io.Rax & ~0xFFFFULL) | (InVal & 0xFFFFULL);
        else NewRax = static_cast<uint64_t>(InVal);
        WHV_REGISTER_NAME Names[2] = { WHvX64RegisterRax, WHvX64RegisterRip };
        WHV_REGISTER_VALUE Vals[2]{};
        Vals[0].Reg64 = NewRax;
        Vals[1].Reg64 = Rip + InsLen;
        B.SetVpRegs(Names, 2, Vals);
    }
    return false;
}

bool HandleExceptionExit(WhpBackend& B, const WHV_RUN_VP_EXIT_CONTEXT& Ex, RunSliceResult& OutStop) {
    const uint64_t Rip = Ex.VpContext.Rip;
    const uint32_t Vec = Ex.VpException.ExceptionType;
    const uint64_t ErrCode = Ex.VpException.ErrorCode;
    const uint64_t FaultAddr = Ex.VpException.ExceptionParameter;

    // Persistent WHP instruction traps for RDMSR/WRMSR (incl. 0xE7/0xE8) and MOV CR3.
    if (Vec == 3 && WhpInsnTraps::Instance().IsArmed()) {
        InsnTrapSite Site{};
        uint64_t TrapRip = Rip;
        bool Found = WhpInsnTraps::Instance().Lookup(Rip, Site);
        if (!Found && Rip > 0 && WhpInsnTraps::Instance().Lookup(Rip - 1, Site)) {
            Found = true;
            TrapRip = Rip - 1;
        }
        if (Found) {
            if (WhpNodeCoverage::Instance().IsArmed()) {
                WhpNodeCoverage::Instance().RecordExternalHit(TrapRip);
            }
            if (Site.Kind == InsnTrapKind::Rdmsr) {
                return HandleMsrCommon(B, false, TrapRip, Site.InsLen, OutStop);
            }
            if (Site.Kind == InsnTrapKind::Wrmsr) {
                return HandleMsrCommon(B, true, TrapRip, Site.InsLen, OutStop);
            }
            if (Site.Kind == InsnTrapKind::MovFromCr3) {
                WHV_REGISTER_NAME Names[2] = { WhpBackend::GprRegName(Site.GprIdx), WHvX64RegisterRip };
                WHV_REGISTER_VALUE Vals[2]{};
                Vals[0].Reg64 = B.GetLogicalCr3();
                Vals[1].Reg64 = TrapRip + Site.InsLen;
                B.SetVpRegs(Names, 2, Vals);
                return false;
            }
            if (Site.Kind == InsnTrapKind::MovToCr3) {
                uint64_t NewCr3 = 0;
                if (B.GetVpU64(WhpBackend::GprRegName(Site.GprIdx), NewCr3)) {
                    B.SetLogicalCr3(NewCr3);
                    if (uc_engine* Uc = B.GetShadowUc()) {
                        GuestPageTables::InvalidateEngineSelfRefMappings(Uc, true);
                        uc_reg_write(Uc, UC_X86_REG_CR3, &NewCr3);
                        uint64_t CurProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
                        if (!CurProcUc) CurProcUc = EPROCESS_BASE_UC;
                        static_assert(offsetof(_KPROCESS, DirectoryTableBase) == 0x28, "_KPROCESS.DirectoryTableBase must be at +0x28");
                        UnicornMem::WriteGuestBytes(Uc, CurProcUc + offsetof(_KPROCESS, DirectoryTableBase), &NewCr3, sizeof(NewCr3));
                        GuestPageTables::EnsureHierarchyForProcess(NewCr3, CurProcUc);
                        GuestPageTables::ApplyCr3OverridesToEngine(Uc);
                    }
                }
                B.SetVpU64(WHvX64RegisterRip, TrapRip + Site.InsLen);
                return false;
            }
        }
    }

    // One-shot WHP coverage INT3 (#BP): restore original byte and re-execute transparently.
    // Genuine guest INT3 instructions not registered in WhpNodeCoverage fall through to SEH.
    if (Vec == 3 && WhpNodeCoverage::Instance().IsArmed()) {
        if (WhpNodeCoverage::Instance().TryHandleBreakpoint(Rip)) {
            B.SetVpU64(WHvX64RegisterRip, Rip);
            return false;
        }
        if (Rip > 0 && WhpNodeCoverage::Instance().TryHandleBreakpoint(Rip - 1)) {
            B.SetVpU64(WHvX64RegisterRip, Rip - 1);
            return false;
        }
    }

    uint8_t Bytes[16] = {};
    const bool HasBytes = B.ReadMem(Rip, Bytes, sizeof(Bytes));

    // Pre-D probe verified AMD #GPs architectural MSRs (e.g., 0x3A, 0x1A0); decode 0F 32 / 0F 30 directly.
    if (Vec == 13 && HasBytes) {
        if (Bytes[0] == 0x0F && (Bytes[1] == 0x32 || Bytes[1] == 0x30)) {
            return HandleMsrCommon(B, Bytes[1] == 0x30, Rip, 2, OutStop);
        }
        if (Bytes[0] == 0xCD &&
            (Bytes[1] == 0x29 || Bytes[1] == 0x2C || Bytes[1] == 0x2D || Bytes[1] == 0x05)) {
            const uint32_t IntVec = Bytes[1];
            if (uc_engine* Uc = B.GetShadowUc()) {
                const uint64_t NextRip = Rip + 2ULL;
                B.SyncFullStateToShadow(NextRip);
                UnicornEmu::Hooks::OnInterrupt(Uc, IntVec, nullptr);
                B.SyncRegions();
                RefreshProtectionsAndFlushIfNeeded(B);
                if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
                    B.SyncFullStateFromShadow(true);
                    OutStop = MakeResult(RunExitReason::Stopped, Rip, IntVec, (IntVec == 0x29) ? "fastfail" : "interrupt_stop");
                    return true;
                }
                uint64_t ResumeRip = 0;
                if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
                    B.SyncFullStateFromShadow(false);
                    B.SetVpU64(WHvX64RegisterRip, ResumeRip);
                    return false;
                }
                if (SehDispatch::IsPendingFilterDispatch()) {
                    B.SyncFullStateFromShadow(true);
                    return false;
                }
                B.SyncFullStateFromShadow(true);
                return false;
            }
        }
    }

    if (Vec == 14) {
        if (GuestPageTables::IsSelfRefVa(FaultAddr) || GuestPageTables::IsPfnDatabaseVa(FaultAddr)) {
            // Bounce-step read-only self-ref / PFN probes on ShadowUc to stay on WHP.
            // Self-ref writes hand off to Unicorn so 2 MB PDE / reserved-bit / INVLPG stay exact.
            if ((ErrCode & 2ULL) == 0ULL) {
                bool Handled = false;
                const bool Stop = TryBounceStepOnShadowUc(B, Rip, /*IsRepIo=*/false, Handled, OutStop);
                if (Handled) return Stop;
            }
            OutStop = SwitchOrError(B, Rip, RunExitReason::MemoryFault, static_cast<uint32_t>(ErrCode), "selfref_or_pfndb_access");
            return true;
        }
    }

    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, Vec, "no_shadow_uc");
        return true;
    }

    if (!B.SyncFullStateToShadow(Rip)) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, Vec, "shadow_sync_failed");
        return true;
    }

    if (Vec == 1) {
        uint8_t PrevByte = 0;
        if (Rip >= 1 && B.ReadMem(Rip - 1, &PrevByte, 1) && PrevByte == 0xF1) {
            uint64_t FaultRip = Rip - 1;
            uc_reg_write(Uc, UC_X86_REG_RIP, &FaultRip);
        }
        uint64_t Rflags = 0;
        uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags);
        Rflags &= ~0x100ULL;
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &Rflags);
        B.SetVpU64(WHvX64RegisterRflags, Rflags | 0x2ULL);
    }

    // Try InsnEmulator for #UD and privileged/system instructions that #GP on WHP.
    const bool IsXsetbv = HasBytes && Bytes[0] == 0x0F && Bytes[1] == 0x01 && Bytes[2] == 0xD1;
    const bool IsEmulatableGp = HasBytes && Vec == 13 && (
        IsXsetbv ||
        (Bytes[0] == 0x66 && Bytes[1] == 0x0F && Bytes[2] == 0x38 && Bytes[3] == 0x82) || // INVPCID
        (Bytes[0] == 0x0F && Bytes[1] == 0x33) || // RDPMC
        (Bytes[0] == 0x0F && Bytes[1] == 0x09) || // WBINVD
        (Bytes[0] == 0x0F && Bytes[1] == 0x08) || // INVD
        (Bytes[0] == 0x0F && Bytes[1] == 0x06)    // CLTS
    );
    if (Vec == 6 || IsEmulatableGp) {
        uint64_t WhpCr0 = 0, WhpXcr0 = 0;
        if (B.GetVpU64(WHvX64RegisterCr0, WhpCr0)) {
            uc_reg_write(Uc, UC_X86_REG_CR0, &WhpCr0);
        }
        if (B.GetVpU64(WHvX64RegisterXCr0, WhpXcr0)) {
            InsnEmulator::SetEngineXcr0(Uc, WhpXcr0);
        }
        InsnEmulator::GetPendingInsnFault() = {};
        if (InsnEmulator::TryEmulate(Uc, Rip)) {
            B.SyncFullStateFromShadow(true);
            uint64_t NewCr0 = 0;
            if (uc_reg_read(Uc, UC_X86_REG_CR0, &NewCr0) == UC_ERR_OK) {
                B.SetVpU64(WHvX64RegisterCr0, NewCr0);
            }
            if (IsXsetbv) {
                B.SetVpU64(WHvX64RegisterXCr0, InsnEmulator::GetEngineXcr0(Uc));
            }
            return false;
        }
        auto& InsnFault = InsnEmulator::GetPendingInsnFault();
        if (InsnFault.Active) {
            const uint32_t Code = InsnFault.ExceptionCode;
            const uint64_t FAddr = InsnFault.FaultAddress;
            const uint64_t AType = InsnFault.AccessType;
            InsnFault = {};
            if (SehDispatch::DispatchException(Uc, Code, FAddr, AType)) {
                uint64_t ResumeRip = 0;
                if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
                    B.SyncFullStateFromShadow(false);
                    B.SetVpU64(WHvX64RegisterRip, ResumeRip);
                    return false;
                }
                B.SyncFullStateFromShadow(true);
                return false;
            }
            if (B.AllowUnicornFallback()) {
                KevlarTelemetry::UndoLastSeh();
            }
            OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, Vec, "unhandled_emulated_insn_fault");
            return true;
        }
    }

    uint32_t ExCode = SehDispatch::IntNoToExceptionCode(Vec);
    uint64_t AccessType = (Vec == 14 && (ErrCode & 2ULL)) ? 1ULL : 0ULL;
    uint64_t ParamAddr = (Vec == 14) ? FaultAddr : Rip;
    if (Vec == 13) {
        UnicornEmu::ClassifyGpException(Uc, Rip, ExCode, ParamAddr, AccessType);
    }

    if (SehDispatch::DispatchException(Uc, ExCode, ParamAddr, AccessType)) {
        uint64_t ResumeRip = 0;
        if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
            B.SyncFullStateFromShadow(false);
            B.SetVpU64(WHvX64RegisterRip, ResumeRip);
            return false;
        }
        B.SyncFullStateFromShadow(true);
        return false;
    }

    if (B.AllowUnicornFallback()) {
        KevlarTelemetry::UndoLastSeh();
    }
    OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, Vec, "unhandled_exception");
    return true;
}

} // namespace

RunSliceResult RunLoop(WhpBackend& Backend, uint64_t StartRip, uint64_t UntilRip) {
    ScopedWhpExecThread WhpExecScope;
    Backend.SyncTlbEpochIfNeeded();
    if (!Backend.SetVpU64(WHvX64RegisterRip, StartRip)) {
        return MakeResult(RunExitReason::Error, StartRip, 0, "set_start_rip_failed");
    }

    WHV_RUN_VP_EXIT_CONTEXT Ex{};
    const auto& Api = Backend.GetApi();
    WHV_PARTITION_HANDLE Part = Backend.GetPartition();

    for (;;) {
        if (KevlarGlobal::StopRequested || Backend.IsStopRequested()) {
            uint64_t CurRip = StartRip;
            Backend.GetVpU64(WHvX64RegisterRip, CurRip);
            return MakeResult(RunExitReason::Stopped, CurRip, 0, "stop_requested");
        }

        std::memset(&Ex, 0, sizeof(Ex));
        const HRESULT Hr = Api.RunVirtualProcessor(Part, Backend.GetVpIndex(), &Ex, sizeof(Ex));
        if (FAILED(Hr)) {
            return SwitchOrError(Backend, StartRip, RunExitReason::Error, static_cast<uint32_t>(Hr), "run_vp_failed");
        }

        RunSliceResult StopRes{};
        bool ShouldStop = false;

        switch (Ex.ExitReason) {
        case WHvRunVpExitReasonMemoryAccess:
            ShouldStop = HandleMemoryAccessExit(Backend, Ex, UntilRip, StopRes);
            break;
        case WHvRunVpExitReasonX64Cpuid:
            ShouldStop = HandleCpuidExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonX64Rdtsc:
            ShouldStop = HandleRdtscExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonX64MsrAccess:
            ShouldStop = HandleMsrCommon(
                Backend,
                Ex.MsrAccess.AccessInfo.IsWrite != 0,
                Ex.VpContext.Rip,
                GetEffectiveInsLen(Ex, 2),
                StopRes);
            break;
        case WHvRunVpExitReasonX64IoPortAccess:
            ShouldStop = HandleIoPortExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonException:
            ShouldStop = HandleExceptionExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonCanceled:
            if (KevlarGlobal::StopRequested || Backend.IsStopRequested()) {
                return MakeResult(RunExitReason::Stopped, Ex.VpContext.Rip, 0, "canceled");
            }
            Backend.SyncTlbEpochIfNeeded();
            Backend.FlushTlb();
            break;
        case WHvRunVpExitReasonX64Halt:
            return MakeResult(RunExitReason::Completed, Ex.VpContext.Rip, 0, "hlt");
        default:
            StopRes = SwitchOrError(
                Backend, Ex.VpContext.Rip, RunExitReason::Error,
                static_cast<uint32_t>(Ex.ExitReason), "unsupported_whp_exit");
            ShouldStop = true;
            break;
        }

        if (ShouldStop) return StopRes;
    }
}

} // namespace KevlarBackend::WhpExitDispatch
