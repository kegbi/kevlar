#include "core/exec/whp_exit_dispatch.h"

#include "core/diagnostics/exec_trace.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_exit_fastpath.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/whp_nested_svm.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/instruction_emulator.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "api/nt/nt_memory.h"
#include "api/ke/ke_apc.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>

#include <cstring>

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
        B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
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

bool HandleSentinelCall(WhpBackend& B, uint64_t EffGva, uint8_t ExitCr8, RunSliceResult& OutStop) {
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
                B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
                return false;
            }
            B.SyncFullStateFromShadow(true);
            return false;
        }
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Exception, 3, "seh_filter_complete_failed");
        return true;
    }

    const StubEntry* Entry = UnicornEmu::LookupSentinelSlot(EffGva);
    if (WhpExitFastpath::TryFastSentinelCall(B, Uc, Entry, ExitCr8)) {
        return false;
    }

    const bool NeedFullSync = WhpExitFastpath::SentinelNeedsFullFpDrSync(Entry);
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
        B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
        return false;
    }

    if (SehDispatch::IsPendingFilterDispatch()) {
        SyncOut(true);
        return false;
    }

    // OnSentinelExec only writes RAX on normal return and relies on Unicorn executing 0xC3 (RET).
    // Nested callbacks executed on ShadowUc (e.g., KeIpiGenericCall) terminate at SENTINEL_RET_ADDR.
    uint64_t ShadowRip = EffGva;
    uc_reg_read(Uc, UC_X86_REG_RIP, &ShadowRip);
    if (ShadowRip == EffGva || ShadowRip == SENTINEL_RET_ADDR) {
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
        B.SetLogicalCr3(ShadowCr3);
        SyncOut(true);
        OutStop = SwitchOrError(B, ShadowRip, RunExitReason::Error, 0, "cr3_attach_changed");
        return true;
    }

    // Deliver pending kernel APCs after popping the sentinel return address so callbacks see caller RIP/RSP.
    if (!KevlarGlobal::StopRequested && !B.IsStopRequested() && KeHasPendingKernelApcsFast()) {
        uint64_t ShadowCr8 = 0;
        uc_reg_read(Uc, UC_X86_REG_CR8, &ShadowCr8);
        if (ShadowCr8 > 0) {
            // Under Nested SVM, arm CR8-write interception on the VMCB and stay on WHP (switches == 0).
            if (B.IsNestedSvmActive()) {
                SyncOut(true);
                if (B.BounceL2ToL1ForVmcbReload(ShadowRip)) {
                    if (SvmVmcb* Vmcb = B.GetVmcb()) {
                        Vmcb->InterceptCr |= kSvmInterceptCr8Write;
                        Vmcb->VmcbClean = 0u;
                    }
                    return false;
                }
            }
            // APC is deferred by IRQL/CR8; guest may lower CR8 inline (MOV CR8, 0 does not VM-exit on flat WHP).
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

bool HandleSysModCall(WhpBackend& B, uint64_t EffGva, uint8_t ExitCr8, RunSliceResult& OutStop) {
    std::string CachedName;
    bool CachedKnown = false;
    const bool InCache = UnicornEmu::LookupCachedSysModFunc(EffGva, CachedName, CachedKnown);

    uc_engine* Uc = B.GetShadowUc();
    if (InCache && CachedKnown && Uc &&
        WhpExitFastpath::TryFastApiCall(
            B, Uc, CachedName.c_str(), false, false, ExitCr8, KevlarTelemetry::WhpExitCounter::FastSysmod)) {
        return false;
    }

    if (!InCache) {
        bool IntHandled = false;
        bool IntStop = TryDispatchSoftwareIntFromIdt(B, EffGva, IntHandled, OutStop);
        if (IntHandled) return IntStop;
    }

    if (!Uc) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "no_shadow_uc");
        return true;
    }

    const bool NeedFullSync = !InCache || WhpExitFastpath::ApiNeedsFullFpDrSync(CachedName, false);
    const bool SyncInOk = NeedFullSync ? B.SyncFullStateToShadow(EffGva) : B.SyncCoreRegsToShadow(EffGva);
    if (!SyncInOk) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "shadow_sync_failed");
        return true;
    }
    auto SyncOut = [&](bool SyncRip) {
        if (NeedFullSync) B.SyncFullStateFromShadow(SyncRip);
        else B.SyncCoreRegsFromShadow(SyncRip);
    };

    UnicornEmu::Hooks::OnSysModExec(Uc, EffGva, 1, nullptr);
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
        B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
        return false;
    }

    uint64_t NewRip = EffGva;
    uc_reg_read(Uc, UC_X86_REG_RIP, &NewRip);
    SyncOut(true);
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
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::MemSentinel);
            return HandleSentinelCall(B, EffGva, static_cast<uint8_t>(Ex.VpContext.Cr8), OutStop);
        }
        if (WhpGpaPageTableManager::IsSysModGva(EffGva)) {
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::MemSysmod);
            return HandleSysModCall(B, EffGva, static_cast<uint8_t>(Ex.VpContext.Cr8), OutStop);
        }
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::MemOther);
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

    KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::MemOther);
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

bool MaybeDeliverSingleStepTrap(WhpBackend& B, uint64_t NextRip, uint64_t ExitRflags, RunSliceResult& OutStop) {
    if ((ExitRflags & 0x100ULL) == 0ULL) {
        return false;
    }
    uc_engine* Uc = B.GetShadowUc();
    if (!Uc) {
        OutStop = SwitchOrError(B, NextRip, RunExitReason::Exception, 1, "no_shadow_uc_tf");
        return true;
    }
    if (!B.SyncFullStateToShadow(NextRip)) {
        OutStop = SwitchOrError(B, NextRip, RunExitReason::Exception, 1, "shadow_sync_failed_tf");
        return true;
    }
    uint64_t ClearedRflags = (ExitRflags & ~0x100ULL) | 0x2ULL;
    uc_reg_write(Uc, UC_X86_REG_RFLAGS, &ClearedRflags);
    uint64_t Dr6 = 0xFFFF0FF0ULL;
    uc_reg_read(Uc, UC_X86_REG_DR6, &Dr6);
    Dr6 = (Dr6 & ~0xFULL) | 0x4000ULL;
    uc_reg_write(Uc, UC_X86_REG_DR6, &Dr6);
    if (B.IsGuestStateInVmcb()) {
        B.SetGuestU64(WHvX64RegisterRflags, ClearedRflags);
        B.SetGuestU64(WHvX64RegisterDr6, Dr6);
    } else {
        WHV_REGISTER_NAME Regs[2] = { WHvX64RegisterRflags, WHvX64RegisterDr6 };
        WHV_REGISTER_VALUE Vals[2]{};
        Vals[0].Reg64 = ClearedRflags;
        Vals[1].Reg64 = Dr6;
        B.SetVpRegs(Regs, 2, Vals);
    }

    if (SehDispatch::DispatchException(Uc, STATUS_SINGLE_STEP_EX, NextRip, 0ULL)) {
        uint64_t ResumeRip = 0;
        if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
            B.SyncFullStateFromShadow(false);
            B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
            return false;
        }
        B.SyncFullStateFromShadow(true);
        return false;
    }
    if (B.AllowUnicornFallback()) {
        KevlarTelemetry::UndoLastSeh();
    }
    OutStop = SwitchOrError(B, NextRip, RunExitReason::Exception, 1, "unhandled_single_step");
    return true;
}

bool HandleMsrCommon(WhpBackend& B, bool IsWrite, uint64_t Rip, uint64_t InsLen, uint64_t ExitRflags, RunSliceResult& OutStop) {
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
        B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
        return false;
    }
    if (SehDispatch::IsPendingFilterDispatch()) {
        B.SyncCoreRegsFromShadow(true);
        return false;
    }
    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        OutStop = MakeResult(RunExitReason::Stopped, Rip, 13, "unhandled_msr_gp");
        return true;
    }

    if (!IsWrite) {
        uint64_t Rax = 0, Rdx = 0;
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        if (B.IsGuestStateInVmcb()) {
            B.SetGuestU64(WHvX64RegisterRax, Rax);
            B.SetVpU64(WHvX64RegisterRdx, Rdx);
            B.SetGuestU64(WHvX64RegisterRip, Rip + InsLen);
        } else {
            WHV_REGISTER_NAME Names[3] = { WHvX64RegisterRax, WHvX64RegisterRdx, WHvX64RegisterRip };
            WHV_REGISTER_VALUE Vals[3]{};
            Vals[0].Reg64 = Rax;
            Vals[1].Reg64 = Rdx;
            Vals[2].Reg64 = Rip + InsLen;
            B.SetVpRegs(Names, 3, Vals);
        }
    } else {
        uint64_t Rcx = 0, Rax = 0, Rdx = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        const uint32_t MsrId = static_cast<uint32_t>(Rcx);
        const uint64_t MsrVal = (Rax & 0xFFFFFFFFULL) | (Rdx << 32);
        switch (MsrId) {
        case 0xC0000080u: B.SetGuestU64(WHvX64RegisterEfer, MsrVal); break;
        case 0xC0000081u: B.SetVpU64(WHvX64RegisterStar, MsrVal); break;
        case 0xC0000082u: B.SetVpU64(WHvX64RegisterLstar, MsrVal); break;
        case 0xC0000083u: B.SetVpU64(WHvX64RegisterCstar, MsrVal); break;
        case 0xC0000084u: B.SetVpU64(WHvX64RegisterSfmask, MsrVal); break;
        case 0xC0000100u: {
            WHV_REGISTER_NAME FsN = WHvX64RegisterFs;
            WHV_REGISTER_VALUE FsV{};
            if (B.GetVpRegs(&FsN, 1, &FsV)) {
                FsV.Segment.Base = MsrVal;
                B.SetVpRegs(&FsN, 1, &FsV);
            }
            break;
        }
        case 0xC0000101u: {
            WHV_REGISTER_NAME GsN = WHvX64RegisterGs;
            WHV_REGISTER_VALUE GsV{};
            if (B.GetVpRegs(&GsN, 1, &GsV)) {
                GsV.Segment.Base = MsrVal;
                B.SetVpRegs(&GsN, 1, &GsV);
            }
            break;
        }
        case 0xC0000102u: B.SetVpU64(WHvX64RegisterKernelGsBase, MsrVal); break;
        case 0xC0000103u: B.SetVpU64(WHvX64RegisterTscAux, MsrVal); break;
        case 0x277u:
            B.SetVpU64(WHvX64RegisterPat, MsrVal);
            if (B.IsNestedSvmActive() && B.GetVmcb()) {
                B.GetVmcb()->GPat = MsrVal;
            }
            break;
        default: break;
        }
        B.SetGuestU64(WHvX64RegisterRip, Rip + InsLen);
    }
    return MaybeDeliverSingleStepTrap(B, Rip + InsLen, ExitRflags, OutStop);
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
    return MaybeDeliverSingleStepTrap(B, Rip + InsLen, Ex.VpContext.Rflags, OutStop);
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
    return MaybeDeliverSingleStepTrap(B, Rip + InsLen, Ex.VpContext.Rflags, OutStop);
}

bool HandleIoPortExit(WhpBackend& B, const WHV_RUN_VP_EXIT_CONTEXT& Ex, RunSliceResult& OutStop) {
    const uint64_t Rip = Ex.VpContext.Rip;
    const auto& Io = Ex.IoPortAccess;
    if (Io.AccessInfo.StringOp || Io.AccessInfo.RepPrefix) {
        bool Handled = false;
        const bool Stop = WhpExitFastpath::TryBounceStepOnShadowUc(B, Rip, /*IsRepIo=*/true, Handled, OutStop);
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
    return MaybeDeliverSingleStepTrap(B, Rip + InsLen, Ex.VpContext.Rflags, OutStop);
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
                return HandleMsrCommon(B, false, TrapRip, Site.InsLen, Ex.VpContext.Rflags, OutStop);
            }
            if (Site.Kind == InsnTrapKind::Wrmsr) {
                return HandleMsrCommon(B, true, TrapRip, Site.InsLen, Ex.VpContext.Rflags, OutStop);
            }
            if (Site.Kind == InsnTrapKind::Invlpg) {
                if (WhpExitFastpath::TryHandleInvlpgTrap(B, TrapRip, Site)) {
                    return MaybeDeliverSingleStepTrap(B, TrapRip + Site.InsLen, Ex.VpContext.Rflags, OutStop);
                }
            }
            if (Site.Kind == InsnTrapKind::MovFromCr3) {
                WHV_REGISTER_NAME Names[2] = { WhpBackend::GprRegName(Site.GprIdx), WHvX64RegisterRip };
                WHV_REGISTER_VALUE Vals[2]{};
                Vals[0].Reg64 = B.GetLogicalCr3();
                Vals[1].Reg64 = TrapRip + Site.InsLen;
                B.SetVpRegs(Names, 2, Vals);
                return MaybeDeliverSingleStepTrap(B, TrapRip + Site.InsLen, Ex.VpContext.Rflags, OutStop);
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
                return MaybeDeliverSingleStepTrap(B, TrapRip + Site.InsLen, Ex.VpContext.Rflags, OutStop);
            }
        }
    }

    // Stealth hardware DR0..DR3 breakpoints for --watch-rva and --stop-rva.
    if (Vec == 1 && B.HasHostDrSlots()) {
        uint64_t Dr6 = 0;
        if (B.GetVpU64(WHvX64RegisterDr6, Dr6)) {
            WhpBackend::HostDrSlot Slot{};
            if (B.MatchHostDrSlot(Rip, Dr6, Slot)) {
                if (Slot.IsWatch) {
                    static constexpr WHV_REGISTER_NAME kWNames[7] = {
                        WHvX64RegisterRax, WHvX64RegisterRcx, WHvX64RegisterRdx, WHvX64RegisterRbx,
                        WHvX64RegisterRsp, WHvX64RegisterR8,  WHvX64RegisterR9,
                    };
                    WHV_REGISTER_VALUE WV[7]{};
                    B.GetVpRegs(kWNames, 7, WV);
                    ExecTrace::RecordWatchRvaHitFromRegs(
                        Slot.Rva, Rip, WV[0].Reg64, WV[1].Reg64, WV[2].Reg64,
                        WV[3].Reg64, WV[4].Reg64, WV[5].Reg64, WV[6].Reg64);
                }
                if (Slot.IsStop) {
                    Logger::Log("{YEL}[STOP-RVA] hit rva=0x%llx addr=0x%llx{RESET}\n",
                        (unsigned long long)Slot.Rva, (unsigned long long)Rip);
                    KevlarGlobal::SetStopReason("stop_rva");
                    KevlarGlobal::StopRequested = true;
                    OutStop = MakeResult(RunExitReason::Stopped, Rip, 0, "stop_rva");
                    return true;
                }
                // Watch-only hit: clear DR6 B0..B3 and set RFLAGS.RF=1 to step past this instruction.
                WHV_REGISTER_NAME RNames[2] = { WHvX64RegisterDr6, WHvX64RegisterRflags };
                WHV_REGISTER_VALUE RV[2]{};
                RV[0].Reg64 = 0xFFFF0FF0ULL;
                RV[1].Reg64 = Ex.VpContext.Rflags | 0x10000ULL | 0x2ULL;
                B.SetVpRegs(RNames, 2, RV);
                return false;
            }
        }
    }

    // One-shot WHP coverage INT3 (#BP): restore original byte and re-execute transparently.
    // Genuine guest INT3 instructions not registered in WhpNodeCoverage fall through to SEH.
    if (Vec == 3 && WhpNodeCoverage::Instance().IsArmed()) {
        bool ReleasedNptPage = false;
        if (WhpNodeCoverage::Instance().TryHandleBreakpoint(Rip, nullptr, &ReleasedNptPage)) {
            if (ReleasedNptPage) B.FlushTlb();
            B.SetVpU64(WHvX64RegisterRip, Rip);
            return false;
        }
        if (Rip > 0 && WhpNodeCoverage::Instance().TryHandleBreakpoint(Rip - 1, nullptr, &ReleasedNptPage)) {
            if (ReleasedNptPage) B.FlushTlb();
            B.SetVpU64(WHvX64RegisterRip, Rip - 1);
            return false;
        }
    }

    uint8_t Bytes[16] = {};
    const bool HasBytes = B.ReadMem(Rip, Bytes, sizeof(Bytes));

    // Pre-D probe verified AMD #GPs architectural MSRs (e.g., 0x3A, 0x1A0); decode 0F 32 / 0F 30 directly.
    if (Vec == 13 && HasBytes) {
        if (Bytes[0] == 0x0F && (Bytes[1] == 0x32 || Bytes[1] == 0x30)) {
            return HandleMsrCommon(B, Bytes[1] == 0x30, Rip, 2, Ex.VpContext.Rflags, OutStop);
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
                    B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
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
            bool Handled = false;
            const bool Stop = WhpExitFastpath::TryBounceStepOnShadowUc(B, Rip, /*IsRepIo=*/false, Handled, OutStop);
            if (Handled) return Stop;
            OutStop = SwitchOrError(B, Rip, RunExitReason::MemoryFault, static_cast<uint32_t>(ErrCode), "selfref_or_pfndb_access");
            return true;
        }
        if (WhpExitFastpath::TryHandleDemandPteOverrideFault(B, FaultAddr, ErrCode)) {
            return false;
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
                B.SetGuestU64(WHvX64RegisterCr0, NewCr0);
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
                    B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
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
            B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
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

bool ResolveSvmMovCrGpr(WhpBackend& B, const SvmVmcb* Vmcb, bool IsWrite, uint8_t& OutSvmGpr, uint64_t& OutInsLen) {
    if ((Vmcb->ExitInfo1 & (1ULL << 63)) != 0ULL) {
        OutSvmGpr = static_cast<uint8_t>(Vmcb->ExitInfo1 & 0xFULL);
        OutInsLen = (Vmcb->NRip > Vmcb->Rip) ? (Vmcb->NRip - Vmcb->Rip) : (IsWrite ? 4ULL : 3ULL);
        return true;
    }
    uint8_t Bytes[15] = {};
    if (!B.ReadMem(Vmcb->Rip, Bytes, sizeof(Bytes))) return false;
    uint64_t DecLen = 0;
    if (!DecodeSvmMovCrGpr(Bytes, sizeof(Bytes), IsWrite, OutSvmGpr, DecLen)) return false;
    OutInsLen = (Vmcb->NRip > Vmcb->Rip) ? (Vmcb->NRip - Vmcb->Rip) : DecLen;
    return true;
}

bool HandleNestedSvmExit(WhpBackend& B, RunSliceResult& OutStop) {
    SvmVmcb* Vmcb = B.GetVmcb();
    if (!Vmcb) {
        OutStop = SwitchOrError(B, 0, RunExitReason::Error, 0, "missing_svm_vmcb");
        return true;
    }
    struct ScopedL1Trap {
        WhpBackend& Ref;
        explicit ScopedL1Trap(WhpBackend& R) noexcept : Ref(R) { Ref.SetInL1Trap(true); }
        ~ScopedL1Trap() noexcept { Ref.SetInL1Trap(false); }
    } TrapGuard(B);

    const uint64_t ExitCode = Vmcb->ExitCode;
    const uint64_t Rip = Vmcb->Rip;
    const uint64_t Rflags = Vmcb->Rflags;
    const uint64_t NRipLen = (Vmcb->NRip > Rip) ? (Vmcb->NRip - Rip) : 0ULL;

    if (ExitCode >= kSvmExitReadDr0 && ExitCode <= kSvmExitReadDr7) {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedDr);
        const uint8_t DrIdx = static_cast<uint8_t>(ExitCode - kSvmExitReadDr0);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, false, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_dr_read_decode_failed");
            return true;
        }
        B.SetGuestU64(SvmGprIndexToWhpReg(GprIdx), B.GetGuestDr(DrIdx));
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    if (ExitCode >= kSvmExitWriteDr0 && ExitCode <= kSvmExitWriteDr7) {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedDr);
        const uint8_t DrIdx = static_cast<uint8_t>(ExitCode - kSvmExitWriteDr0);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, true, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_dr_write_decode_failed");
            return true;
        }
        uint64_t NewVal = 0;
        (void)B.GetGuestU64(SvmGprIndexToWhpReg(GprIdx), NewVal);
        B.SetGuestDr(DrIdx, NewVal);
        if (uc_engine* Uc = B.GetShadowUc()) {
            static constexpr int kDrUcMap[8] = {
                UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
                UC_X86_REG_DR4, UC_X86_REG_DR5, UC_X86_REG_DR6, UC_X86_REG_DR7
            };
            uint64_t ShadowVal = B.GetGuestDr(DrIdx);
            uc_reg_write(Uc, kDrUcMap[DrIdx], &ShadowVal);
        }
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }

    switch (ExitCode) {
    case kSvmExitMsr: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::Msr);
        const bool IsWrite = (Vmcb->ExitInfo1 & 1ULL) != 0ULL;
        return HandleMsrCommon(B, IsWrite, Rip, NRipLen ? NRipLen : 2ULL, Rflags, OutStop);
    }
    case kSvmExitReadCr0: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr0Cr4);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, false, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr0_read_decode_failed");
            return true;
        }
        B.SetGuestU64(SvmGprIndexToWhpReg(GprIdx), B.GetLogicalCr0());
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitWriteCr0: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr0Cr4);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, true, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr0_write_decode_failed");
            return true;
        }
        uint64_t NewCr0 = 0;
        if (B.GetGuestU64(SvmGprIndexToWhpReg(GprIdx), NewCr0)) {
            B.SetLogicalCr0(NewCr0);
            Vmcb->Cr0 = (NewCr0 | 0x80000001ULL); // Preserve PE|PG; allow WP/TS toggles
            if (uc_engine* Uc = B.GetShadowUc()) {
                uc_reg_write(Uc, UC_X86_REG_CR0, &NewCr0);
            }
        }
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitReadCr4: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr0Cr4);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, false, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr4_read_decode_failed");
            return true;
        }
        B.SetGuestU64(SvmGprIndexToWhpReg(GprIdx), B.GetLogicalCr4());
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitWriteCr4: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr0Cr4);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, true, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr4_write_decode_failed");
            return true;
        }
        uint64_t NewCr4 = 0;
        if (B.GetGuestU64(SvmGprIndexToWhpReg(GprIdx), NewCr4)) {
            const uint64_t OldCr4 = B.GetLogicalCr4();
            B.SetLogicalCr4(NewCr4);
            Vmcb->Cr4 = B.SanitizeCr4Public(NewCr4);
            if (((OldCr4 ^ NewCr4) & ((1ULL << 7) | (1ULL << 17))) != 0ULL) {
                Vmcb->TlbControl = 1u; // Flush TLB on PGE or PCIDE change
            }
            if (uc_engine* Uc = B.GetShadowUc()) {
                uc_reg_write(Uc, UC_X86_REG_CR4, &NewCr4);
            }
        }
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitNpf: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedNpf);
        const NpfAction Act = WhpSharedPartition::Instance().GetNestedNpt().HandleNpf(
            Vmcb->ExitInfo2, Vmcb->ExitInfo1, Vmcb);
        if (Act == NpfAction::ResumedSplitExec) {
            return false;
        }
        if (Act == NpfAction::BounceWriteWatch) {
            bool Handled = false;
            const bool Stop = WhpExitFastpath::TryBounceStepOnShadowUc(B, Rip, /*IsRepIo=*/false, Handled, OutStop);
            if (Handled) return Stop;
        }
        OutStop = SwitchOrError(B, Rip, RunExitReason::MemoryFault, static_cast<uint32_t>(Vmcb->ExitInfo1), "svm_npf_unhandled");
        return true;
    }
    case kSvmExitReadCr3: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr3);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, false, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr3_read_decode_failed");
            return true;
        }
        B.SetGuestU64(SvmGprIndexToWhpReg(GprIdx), B.GetLogicalCr3());
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitWriteCr3: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr3);
        uint8_t GprIdx = 0; uint64_t InsLen = 3ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, true, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr3_write_decode_failed");
            return true;
        }
        uint64_t NewCr3 = 0;
        if (B.GetGuestU64(SvmGprIndexToWhpReg(GprIdx), NewCr3)) {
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
            Vmcb->TlbControl = 1u;
        }
        Vmcb->Rip = Rip + InsLen;
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitInvlpg: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedInvlpg);
        if (uc_engine* Uc = B.GetShadowUc()) {
            GuestPageTables::SyncEnginePageFromGuestPte(Uc, Vmcb->ExitInfo1);
        }
        B.SyncTlbEpochIfNeeded();
        Vmcb->TlbControl = 1u;
        Vmcb->Rip = Rip + (NRipLen ? NRipLen : 3ULL);
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Rflags, OutStop);
    }
    case kSvmExitWriteCr8: {
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedCr8);
        uint8_t GprIdx = 0; uint64_t InsLen = 4ULL;
        if (!ResolveSvmMovCrGpr(B, Vmcb, true, GprIdx, InsLen)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_cr8_write_decode_failed");
            return true;
        }
        uint64_t NewCr8 = 0;
        (void)B.GetGuestU64(SvmGprIndexToWhpReg(GprIdx), NewCr8);
        NewCr8 &= 0xFULL;
        B.SetGuestU64(WHvX64RegisterCr8, NewCr8);
        uc_engine* Uc = B.GetShadowUc();
        if (Uc) {
            UnicornEmu::SetEngineIrql(Uc, static_cast<uint8_t>(NewCr8));
        }
        Vmcb->Rip = Rip + InsLen;
        const bool PendingApc = KeHasPendingKernelApcsFast();
        if (NewCr8 == 0 && PendingApc && Uc) {
            Vmcb->InterceptCr &= ~kSvmInterceptCr8Write;
            Vmcb->VmcbClean = 0u;
            if (B.SyncFullStateToShadow(Vmcb->Rip)) {
                KeDeliverPendingApcsForCurrentThread();
                B.SyncRegions();
                RefreshProtectionsAndFlushIfNeeded(B);
                if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
                    B.SyncFullStateFromShadow(true);
                    OutStop = MakeResult(RunExitReason::Stopped, Vmcb->Rip, 0, "stop_requested");
                    return true;
                }
                uint64_t ResumeRip = 0;
                if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
                    B.SyncFullStateFromShadow(false);
                    B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
                    return false;
                }
                B.SyncFullStateFromShadow(true);
            }
        } else if (!PendingApc) {
            Vmcb->InterceptCr &= ~kSvmInterceptCr8Write;
            Vmcb->VmcbClean = 0u;
        }
        return MaybeDeliverSingleStepTrap(B, Vmcb->Rip, Vmcb->Rflags, OutStop);
    }
    case kSvmExitHlt:
        OutStop = MakeResult(RunExitReason::Completed, Rip, 0, "hlt");
        return true;
    case kSvmExitVmrun:
    case kSvmExitVmmcall:
    case kSvmExitVmload:
    case kSvmExitVmsave:
    case kSvmExitStgi:
    case kSvmExitClgi:
    case kSvmExitSkinit:
    case kSvmExitInvlpga: {
        // Hide SVM from guest drivers by injecting #UD (STATUS_ILLEGAL_INSTRUCTION).
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedVmexitOther);
        uc_engine* Uc = B.GetShadowUc();
        if (!Uc || !B.SyncFullStateToShadow(Rip)) {
            OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, 6, "svm_ud_no_shadow");
            return true;
        }
        if (SehDispatch::DispatchException(Uc, STATUS_ILLEGAL_INSTRUCTION_EX, Rip, 0ULL)) {
            uint64_t ResumeRip = 0;
            if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
                B.SyncFullStateFromShadow(false);
                B.SetGuestU64(WHvX64RegisterRip, ResumeRip);
                return false;
            }
            B.SyncFullStateFromShadow(true);
            return false;
        }
        if (B.AllowUnicornFallback()) {
            KevlarTelemetry::UndoLastSeh();
        }
        OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, 6, "unhandled_svm_ud");
        return true;
    }
    default:
        KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::NestedVmexitOther);
        Logger::Log("{RED}[WHP-SVM] Unhandled VMEXIT code=0x%llx info1=0x%llx info2=0x%llx rip=0x%llx cr0=0x%llx cr3=0x%llx cr4=0x%llx efer=0x%llx{RESET}\n",
            (unsigned long long)ExitCode, (unsigned long long)Vmcb->ExitInfo1, (unsigned long long)Vmcb->ExitInfo2,
            (unsigned long long)Rip, (unsigned long long)Vmcb->Cr0, (unsigned long long)Vmcb->Cr3,
            (unsigned long long)Vmcb->Cr4, (unsigned long long)Vmcb->Efer);
        OutStop = SwitchOrError(B, Rip, RunExitReason::Error, static_cast<uint32_t>(ExitCode), "svm_vmexit_unhandled");
        return true;
    }
}

} // namespace

RunSliceResult RunLoop(WhpBackend& Backend, uint64_t StartRip, uint64_t UntilRip) {
    ScopedWhpExecThread WhpExecScope;
    Backend.SyncTlbEpochIfNeeded();
    if (Backend.IsNestedSvmActive() && !Backend.QueryVpInNestedL2()) {
        if (SvmVmcb* Vmcb = Backend.GetVmcb()) {
            Vmcb->Rip = StartRip;
        }
        if (!Backend.SetVpU64(WHvX64RegisterRip, Backend.GetL1LoopRip())) {
            return MakeResult(RunExitReason::Error, StartRip, 0, "set_l1_loop_rip_failed");
        }
    } else if (!Backend.SetVpU64(WHvX64RegisterRip, StartRip)) {
        return MakeResult(RunExitReason::Error, StartRip, 0, "set_start_rip_failed");
    }

    WHV_RUN_VP_EXIT_CONTEXT Ex{};
    const auto& Api = Backend.GetApi();
    WHV_PARTITION_HANDLE Part = Backend.GetPartition();

    for (;;) {
        if (KevlarGlobal::StopRequested || Backend.IsStopRequested()) {
            uint64_t CurRip = StartRip;
            Backend.GetGuestU64(WHvX64RegisterRip, CurRip);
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
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::Cpuid);
            ShouldStop = HandleCpuidExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonX64Rdtsc:
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::Rdtsc);
            ShouldStop = HandleRdtscExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonX64MsrAccess:
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::Msr);
            ShouldStop = HandleMsrCommon(
                Backend,
                Ex.MsrAccess.AccessInfo.IsWrite != 0,
                Ex.VpContext.Rip,
                GetEffectiveInsLen(Ex, 2),
                Ex.VpContext.Rflags,
                StopRes);
            break;
        case WHvRunVpExitReasonX64IoPortAccess:
            if (Backend.IsNestedSvmActive() &&
                Ex.IoPortAccess.PortNumber == kWhpNestedTrapPort &&
                Ex.VpContext.Rip == Backend.GetL1VmexitTrapRip()) {
                Backend.SetVpU64(WHvX64RegisterRip, Backend.GetL1LoopRip());
                ShouldStop = HandleNestedSvmExit(Backend, StopRes);
                break;
            }
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::IoPort);
            ShouldStop = HandleIoPortExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonException:
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::Exception);
            ShouldStop = HandleExceptionExit(Backend, Ex, StopRes);
            break;
        case WHvRunVpExitReasonCanceled:
            KevlarTelemetry::RecordWhpExit(KevlarTelemetry::WhpExitCounter::Canceled);
            if (KevlarGlobal::StopRequested || Backend.IsStopRequested()) {
                return MakeResult(RunExitReason::Stopped, Ex.VpContext.Rip, 0, "canceled");
            }
            Backend.SyncTlbEpochIfNeeded();
            Backend.FlushTlb();
            break;
        case WHvRunVpExitReasonX64Halt:
            return MakeResult(RunExitReason::Completed, Ex.VpContext.Rip, 0, "hlt");
        case WHvRunVpExitReasonInvalidVpRegisterValue: {
            uint64_t Ng = 0, Cr0 = 0, Cr3 = 0, Cr4 = 0, Cr8 = 0, Efer = 0, Rfl = 0, Rsp = 0, Dr6 = 0, Dr7 = 0;
            Backend.GetVpU64(WHvX64RegisterNestedGuestState, Ng);
            Backend.GetVpU64(WHvX64RegisterCr0, Cr0);
            Backend.GetVpU64(WHvX64RegisterCr3, Cr3);
            Backend.GetVpU64(WHvX64RegisterCr4, Cr4);
            Backend.GetVpU64(WHvX64RegisterCr8, Cr8);
            Backend.GetVpU64(WHvX64RegisterEfer, Efer);
            Backend.GetVpU64(WHvX64RegisterRflags, Rfl);
            Backend.GetVpU64(WHvX64RegisterRsp, Rsp);
            Backend.GetVpU64(WHvX64RegisterDr6, Dr6);
            Backend.GetVpU64(WHvX64RegisterDr7, Dr7);
            Logger::Log("{RED}[WHP-INVREG] rip=0x%llx ng=0x%llx cr0=0x%llx cr3=0x%llx cr4=0x%llx cr8=0x%llx efer=0x%llx rfl=0x%llx rsp=0x%llx dr6=0x%llx dr7=0x%llx{RESET}\n",
                (unsigned long long)Ex.VpContext.Rip, (unsigned long long)Ng,
                (unsigned long long)Cr0, (unsigned long long)Cr3, (unsigned long long)Cr4,
                (unsigned long long)Cr8, (unsigned long long)Efer, (unsigned long long)Rfl,
                (unsigned long long)Rsp, (unsigned long long)Dr6, (unsigned long long)Dr7);
            StopRes = SwitchOrError(
                Backend, Ex.VpContext.Rip, RunExitReason::Error,
                static_cast<uint32_t>(Ex.ExitReason), "unsupported_whp_exit");
            ShouldStop = true;
            break;
        }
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
