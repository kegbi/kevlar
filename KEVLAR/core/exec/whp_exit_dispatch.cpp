#include "core/exec/whp_exit_dispatch.h"

#include "core/exec/whp_backend.h"
#include "core/exec/unicorn_engine.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include "host/config/config.h"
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
            B.GetPtMgr().RefreshProtections();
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

    if (!B.SyncFullStateToShadow(EffGva)) {
        OutStop = SwitchOrError(B, EffGva, RunExitReason::Error, 0, "shadow_sync_failed");
        return true;
    }
    UnicornEmu::Hooks::OnSentinelExec(Uc, EffGva, 1, nullptr);
    B.SyncRegions();
    B.GetPtMgr().RefreshProtections();

    if (KevlarGlobal::StopRequested || B.IsStopRequested()) {
        B.SyncFullStateFromShadow(true);
        OutStop = MakeResult(RunExitReason::Stopped, EffGva, 0, "stop_requested");
        return true;
    }

    if (SehDispatch::IsPendingFilterDispatch()) {
        B.SyncFullStateFromShadow(true);
        return false;
    }

    uint64_t ResumeRip = 0;
    if (UnicornEmu::ConsumePendingSehResume(Uc, ResumeRip)) {
        B.SyncFullStateFromShadow(false);
        B.SetVpU64(WHvX64RegisterRip, ResumeRip);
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
    }

    B.SyncFullStateFromShadow(true);
    return false;
}

bool HandleSysModCall(WhpBackend& B, uint64_t EffGva, RunSliceResult& OutStop) {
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
    B.GetPtMgr().RefreshProtections();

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
        // Retry once in case a host allocation added a new executable region.
        B.SyncRegions();
        uint64_t Translated = 0;
        if (B.GetPtMgr().TranslateGva(EffGva, Translated)) {
            return false;
        }
        OutStop = SwitchOrError(B, Rip, RunExitReason::MemoryFault, static_cast<uint32_t>(Type), "ept_memory_fault");
        return true;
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
    if (!B.SyncCoreRegsToShadow(Rip)) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::Cpuid, 0, "shadow_sync_failed");
        return true;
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
    if (!B.SyncCoreRegsToShadow(Rip)) {
        OutStop = SwitchOrError(B, Rip, RunExitReason::Rdtsc, 0, "shadow_sync_failed");
        return true;
    }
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

    uint8_t Bytes[4] = {};
    const bool HasBytes = B.ReadMem(Rip, Bytes, sizeof(Bytes));

    // Pre-D probe verified AMD #GPs architectural MSRs (e.g., 0x3A, 0x1A0); decode 0F 32 / 0F 30 directly.
    if (Vec == 13 && HasBytes) {
        if (Bytes[0] == 0x0F && (Bytes[1] == 0x32 || Bytes[1] == 0x30)) {
            return HandleMsrCommon(B, Bytes[1] == 0x30, Rip, 2, OutStop);
        }
        if (Bytes[0] == 0xCD && Bytes[1] == 0x29) {
            if (uc_engine* Uc = B.GetShadowUc()) {
                B.SyncFullStateToShadow(Rip);
                UnicornEmu::Hooks::OnInterrupt(Uc, 0x29, nullptr);
                B.SyncFullStateFromShadow(true);
                OutStop = MakeResult(RunExitReason::Exception, Rip, 0x29, "fastfail");
                return true;
            }
        }
    }

    if (Vec == 14) {
        if (GuestPageTables::IsSelfRefVa(FaultAddr) || GuestPageTables::IsPfnDatabaseVa(FaultAddr)) {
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

    const uint32_t ExCode = SehDispatch::IntNoToExceptionCode(Vec);
    const uint64_t AccessType = (Vec == 14 && (ErrCode & 2ULL)) ? 1ULL : 0ULL;
    const uint64_t ParamAddr = (Vec == 14) ? FaultAddr : Rip;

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

    OutStop = SwitchOrError(B, Rip, RunExitReason::Exception, Vec, "unhandled_exception");
    return true;
}

} // namespace

RunSliceResult RunLoop(WhpBackend& Backend, uint64_t StartRip, uint64_t UntilRip) {
    ScopedWhpExecThread WhpExecScope;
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
            return MakeResult(RunExitReason::Stopped, Ex.VpContext.Rip, 0, "canceled");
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
