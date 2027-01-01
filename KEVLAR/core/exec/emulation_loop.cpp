#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/unicorn_backend.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/x64_regs.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include "core/exec/instruction_emulator.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "api/ke/ke_apc.h"
#include "core/exception/seh_dispatch.h"
#include "core/debug/gdb_stub.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

struct EmulationLoopResult {
    bool Ok;
    bool HostCrash;
    DWORD ExceptionCode;
    uint64_t HostExceptionAddr;
    uint64_t HostExceptionInfo0;
    uint64_t HostExceptionInfo1;
    uint64_t CrashRip, CrashRsp, CrashRax, CrashRcx, CrashRdx, CrashR8, CrashR9, CrashRbx;
};

static DWORD CaptureHostExceptionFilter(EXCEPTION_POINTERS* Ep, EmulationLoopResult* R) {
    if (Ep && Ep->ExceptionRecord && R) {
        R->ExceptionCode = Ep->ExceptionRecord->ExceptionCode;
        R->HostExceptionAddr = (uint64_t)(uintptr_t)Ep->ExceptionRecord->ExceptionAddress;
        if (Ep->ExceptionRecord->NumberParameters >= 1)
            R->HostExceptionInfo0 = (uint64_t)Ep->ExceptionRecord->ExceptionInformation[0];
        if (Ep->ExceptionRecord->NumberParameters >= 2)
            R->HostExceptionInfo1 = (uint64_t)Ep->ExceptionRecord->ExceptionInformation[1];
    }
    return EXCEPTION_EXECUTE_HANDLER;
}

static void ResetEngineOldExceptionViaIret(uc_engine* Uc, uint64_t TargetRip) {
    static std::mutex sIretResetMu;
    std::lock_guard<std::mutex> IretGuard(sIretResetMu);
    uint64_t SavedRsp = 0, SavedRflags = 0;
    uint16_t SavedCs = 0x10, SavedSs = 0x18;
    uc_reg_read(Uc, UC_X86_REG_RSP, &SavedRsp);
    uc_reg_read(Uc, UC_X86_REG_RFLAGS, &SavedRflags);
    uc_reg_read(Uc, UC_X86_REG_CS, &SavedCs);
    uc_reg_read(Uc, UC_X86_REG_SS, &SavedSs);
    if ((SavedCs & 3u) == 0u) {
        const uint64_t FrameVa = EXCEPTION_TRAMPOLINE_UC + 0x80ULL;
        uint64_t Frame[5] = { TargetRip, (uint64_t)SavedCs, SavedRflags, SavedRsp, (uint64_t)SavedSs };
        if (void* HostFrame = UnicornMem::UcToHost(FrameVa)) {
            memcpy(HostFrame, Frame, sizeof(Frame));
        } else {
            uc_mem_write(Uc, FrameVa, Frame, sizeof(Frame));
        }
        uc_reg_write(Uc, UC_X86_REG_RSP, &FrameVa);
        uc_emu_start(Uc, EXCEPTION_TRAMPOLINE_UC + 0x10ULL, TargetRip, 0, 1);
        uc_reg_write(Uc, UC_X86_REG_RSP, &SavedRsp);
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &SavedRflags);
    }
}

bool UnicornEmu::ConsumePendingSehResume(uc_engine* Uc, uint64_t& OutTargetRip) {
    auto& Resume = GetPendingSehResume();
    if (!Resume.Active)
        return false;
    OutTargetRip = Resume.TargetRip;
    const bool DoResetOldExcp = Resume.ResetCpuOldException;
    const bool DoFlushTb = Resume.FlushTbBeforeResume;
    Resume.Active = false;
    Resume.ResetCpuOldException = false;
    Resume.FlushTbBeforeResume = false;
    if (DoFlushTb && Uc) {
        KevlarBackend::UnicornBackend Backend(Uc);
        Backend.FlushTlb();
    }
    if (DoResetOldExcp && Uc) {
        ResetEngineOldExceptionViaIret(Uc, OutTargetRip);
    }
    if (Uc) {
        KevlarBackend::UnicornBackend Backend(Uc);
        Backend.WriteReg(KevlarBackend::CpuReg::Rip, OutTargetRip);
    }
    return true;
}

static void RunFastTcgSliceMaintenance(
    uc_engine* Uc,
    uint64_t SliceRip,
    uint64_t& FastProtEpoch,
    uint64_t& FastCr3OvEpoch,
    uint64_t& FastKstructEpoch)
{
    GuestPageTables::FlushPendingWriteThrough(Uc);
    if (!KevlarGlobal::ProfileKstructPath.empty()) {
        const uint64_t CurKsEpoch = UnicornEmu::KstructWatchEpoch.load(std::memory_order_acquire);
        if (FastKstructEpoch != CurKsEpoch) {
            FastKstructEpoch = CurKsEpoch;
            UnicornEmu::SyncKstructWatchesOnEngine(Uc);
        }
    }
    if (FastProtEpoch != UnicornMem::GetProtectionEpoch()) {
        UnicornMem::SyncEngineProtections(Uc, FastProtEpoch, SliceRip);
    }
    if (FastCr3OvEpoch != GuestPageTables::GetCr3OverrideEpoch()) {
        GuestPageTables::SyncEngineCr3Overrides(Uc, FastCr3OvEpoch);
    }
    if (KeHasPendingKernelApcsFast()) {
        GdbStub::ScopedHostCallback HostCb(Uc);
        KeDeliverPendingApcsForCurrentThread();
    }
}

static void RunEmulationLoopGuarded(
    KevlarBackend::ICpuBackend& Backend,
    uc_engine* Uc,
    uint64_t EntryPoint,
    EmulationLoopResult& R)
{
    uint64_t CurrentEmuRip = EntryPoint;
    auto& SseFault = UnicornEmu::GetPendingSseFault();
    SseFault.Active = false;
    UnicornEmu::GetPendingSehResume().Active = false;
    UnicornEmu::GetPendingSehResume().ResetCpuOldException = false;

    static thread_local uc_engine* sLastFastUc = nullptr;
    static thread_local uint64_t sFastProtEpoch = 0;
    static thread_local uint64_t sFastCr3OvEpoch = 0;
    static thread_local uint64_t sFastKstructEpoch = 0;
    if (sLastFastUc != Uc) {
        sLastFastUc = Uc;
        sFastProtEpoch = 0;
        sFastCr3OvEpoch = 0;
        sFastKstructEpoch = 0;
    }

    __try {
    for (;;) {
        if (GdbStub::IsActive()) GdbStub::EnterGuestExec(Uc);
        const KevlarBackend::RunSliceResult Slice = Backend.RunSlice(CurrentEmuRip, SENTINEL_RET_ADDR, 0, 0);
        if (GdbStub::IsActive()) GdbStub::ExitGuestExec(Uc);

        if (KevlarGlobal::StopRequested) {
            R.Ok = false;
            return;
        }

        if (UnicornEmu::ConsumePendingSehResume(Uc, CurrentEmuRip)) {
            continue;
        }

        if (SseFault.Active) {
            SseFault.Active = false;
            Logger::Log("{MAG}SSE fault: dispatching exception for RIP=0x%llx addr=0x%llx{RESET}\n",
                SseFault.FaultRip, SseFault.MemAddr);

            Backend.WriteReg(KevlarBackend::CpuReg::Rip, SseFault.FaultRip);
            if (SehDispatch::DispatchException(Uc, SseFault.ExceptionCode, SseFault.MemAddr)) {
                Backend.ReadReg(KevlarBackend::CpuReg::Rip, CurrentEmuRip);
                continue;
            }

            Logger::Log("{RED}SSE alignment fault unhandled at 0x%llx - stopping{RESET}\n", SseFault.FaultRip);
            if (GdbStub::IsActive()) {
                bool Redirected = false;
                uint64_t NewRip = 0;
                GdbStub::NotifyTrap(Uc, SseFault.FaultRip, 11 /*SIGSEGV*/, &Redirected, &NewRip);
                if (Redirected && !KevlarGlobal::StopRequested) {
                    UnicornEmu::ConsumePendingSehResume(Uc, CurrentEmuRip);
                    CurrentEmuRip = NewRip;
                    continue;
                }
            }
            R.Ok = false;
            return;
        }

        const uc_err Err = static_cast<uc_err>(Slice.RawErrorCode);
        if (Err != UC_ERR_OK) {
            const uint64_t CurrentRip = Slice.ExitRip;

            if (Slice.Reason == KevlarBackend::RunExitReason::InsnInvalid) {
                InsnEmulator::GetPendingInsnFault() = {};
                if (InsnEmulator::TryEmulate(Uc, CurrentRip)) {
                    Backend.ReadReg(KevlarBackend::CpuReg::Rip, CurrentEmuRip);
                    continue;
                }
                auto& InsnFault = InsnEmulator::GetPendingInsnFault();
                if (InsnFault.Active) {
                    uint32_t Code = InsnFault.ExceptionCode;
                    uint64_t FaultAddr = InsnFault.FaultAddress;
                    uint64_t AccType = InsnFault.AccessType;
                    InsnFault = {};
                    if (SehDispatch::DispatchException(Uc, Code, FaultAddr, AccType)) {
                        Backend.ReadReg(KevlarBackend::CpuReg::Rip, CurrentEmuRip);
                        continue;
                    }
                    Logger::Log("{RED}Emulated instruction fault 0x%08x unhandled at 0x%llx - stopping{RESET}\n", Code, CurrentRip);
                    if (GdbStub::IsActive()) {
                        uint8_t Sig = (Code == STATUS_SINGLE_STEP_EX || Code == STATUS_BREAKPOINT_EX)
                            ? 5u
                            : ((Code == STATUS_ILLEGAL_INSTRUCTION_EX || Code == STATUS_PRIVILEGED_INSTRUCTION) ? 4u : 11u);
                        bool Redirected = false;
                        uint64_t NewRip = 0;
                        GdbStub::NotifyTrap(Uc, CurrentRip, Sig, &Redirected, &NewRip);
                        if (Redirected && !KevlarGlobal::StopRequested) {
                            UnicornEmu::ConsumePendingSehResume(Uc, CurrentEmuRip);
                            CurrentEmuRip = NewRip;
                            continue;
                        }
                    }
                    R.Ok = false;
                    return;
                }
                if (SehDispatch::DispatchException(Uc, STATUS_ILLEGAL_INSTRUCTION_EX, 0)) {
                    Backend.ReadReg(KevlarBackend::CpuReg::Rip, CurrentEmuRip);
                    Logger::Log("{CYN}INSN_INVALID (#UD): SEH accepted 0x%08x at 0x%llx -> resume at 0x%llx{RESET}\n",
                        STATUS_ILLEGAL_INSTRUCTION_EX, CurrentRip, CurrentEmuRip);
                    continue;
                }
                if (GdbStub::IsActive()) {
                    bool Redirected = false;
                    uint64_t NewRip = 0;
                    GdbStub::NotifyTrap(Uc, CurrentRip, 4 /*SIGILL*/, &Redirected, &NewRip);
                    if (Redirected && !KevlarGlobal::StopRequested) {
                        UnicornEmu::ConsumePendingSehResume(Uc, CurrentEmuRip);
                        CurrentEmuRip = NewRip;
                        continue;
                    }
                }
            }

            Logger::Log("{RED}Emulation error at RIP={WHT}0x%llx{RED}: %s{RESET}\n",
                CurrentRip, Slice.Detail ? Slice.Detail : uc_strerror(Err));
            R.Ok = false;
            return;
        }

        if (KevlarGlobal::FastTcgMode) {
            const uint64_t SliceRip = Slice.ExitRip;
            UnicornEmu::LastObservedRip.store(SliceRip, std::memory_order_relaxed);
            if (SliceRip != SENTINEL_RET_ADDR) {
                RunFastTcgSliceMaintenance(Uc, SliceRip, sFastProtEpoch, sFastCr3OvEpoch, sFastKstructEpoch);
                CurrentEmuRip = SliceRip;
                continue;
            }
        }

        break;
    }
    } __except (CaptureHostExceptionFilter(GetExceptionInformation(), &R)) {
        GdbStub::ExitGuestExec(Uc);
        R.HostCrash = true;
        if (!R.ExceptionCode) R.ExceptionCode = GetExceptionCode();
        Backend.ReadReg(KevlarBackend::CpuReg::Rip, R.CrashRip);
        std::array<uint64_t, 16> CrashGprs{};
        Backend.ReadGprs(CrashGprs);
        R.CrashRax = CrashGprs[0];
        R.CrashRbx = CrashGprs[1];
        R.CrashRcx = CrashGprs[2];
        R.CrashRdx = CrashGprs[3];
        R.CrashRsp = CrashGprs[7];
        R.CrashR8  = CrashGprs[8];
        R.CrashR9  = CrashGprs[9];
        R.Ok = false;
    }
}

static EmulationLoopResult RunEmulationLoop(uc_engine* Uc, uint64_t EntryPoint) {
    EmulationLoopResult R = {};
    R.Ok = true;
    KevlarBackend::UnicornBackend UcBackend(Uc);

    if (KevlarGlobal::UseWhpBackend && Uc == UnicornEmu::PrimaryEngine) {
        KevlarBackend::WhpBackend Whp(Uc, KevlarGlobal::WhpAllowFallbackToUnicorn, /*PreferVp0=*/true);
        if (!Whp.Initialize()) {
            const std::string Reason = Whp.LastInitError().empty() ? "whp_init_failed" : Whp.LastInitError();
            if (KevlarGlobal::WhpAllowFallbackToUnicorn) {
                Logger::Log("{YEL}[BACKEND] whp init failed (%s); falling back to unicorn{RESET}\n", Reason.c_str());
                KevlarTelemetry::IncrementBackendSwitches();
                KevlarTelemetry::SetBackendActive("unicorn", Reason);
                RunEmulationLoopGuarded(UcBackend, Uc, EntryPoint, R);
                return R;
            }
            Logger::Log("{RED}[BACKEND] whp init failed: %s{RESET}\n", Reason.c_str());
            KevlarGlobal::SetStopReason("whp_init_failed");
            R.Ok = false;
            return R;
        }

        KevlarBackend::GuestCpuState InitState{};
        if (!UcBackend.ExportState(InitState) || !Whp.ImportState(InitState)) {
            const char* Reason = "whp_state_import_failed";
            if (KevlarGlobal::WhpAllowFallbackToUnicorn) {
                Logger::Log("{YEL}[BACKEND] %s; falling back to unicorn{RESET}\n", Reason);
                KevlarTelemetry::IncrementBackendSwitches();
                KevlarTelemetry::SetBackendActive("unicorn", Reason);
                RunEmulationLoopGuarded(UcBackend, Uc, EntryPoint, R);
                return R;
            }
            KevlarGlobal::SetStopReason(Reason);
            R.Ok = false;
            return R;
        }

        Logger::Log("{GRN}[BACKEND] Executing on WHP (entry=0x%llx, until=0x%llx, hw_dirty=%d){RESET}\n",
            (unsigned long long)EntryPoint, (unsigned long long)SENTINEL_RET_ADDR,
            Whp.UseHwDirtyTracking() ? 1 : 0);

        const KevlarBackend::RunSliceResult Slice = Whp.RunSlice(EntryPoint, SENTINEL_RET_ADDR, 0, 0);

        KevlarBackend::GuestCpuState OutState{};
        if (Whp.ExportState(OutState)) {
            // Preserve Unicorn's existing segments/tables/MSRs where WHP didn't alter them,
            // while transferring live GPRs, RIP, RFLAGS, CRs, DRs, FS/GS bases, XCR0, XMM/XSAVE.
            UcBackend.ImportState(OutState);
        }

        if (Slice.Reason == KevlarBackend::RunExitReason::Completed) {
            R.Ok = true;
            return R;
        }
        if (Slice.Reason == KevlarBackend::RunExitReason::Stopped || KevlarGlobal::StopRequested) {
            R.Ok = false;
            return R;
        }
        if (Slice.Reason == KevlarBackend::RunExitReason::SwitchToUnicorn &&
            KevlarGlobal::WhpAllowFallbackToUnicorn) {
            const char* Reason = Slice.Detail ? Slice.Detail : Whp.LastSwitchReason().c_str();
            const uint64_t HandoffRip = Slice.ExitRip ? Slice.ExitRip : EntryPoint;
            Logger::Log("{YEL}[BACKEND] WHP -> Unicorn handoff at RIP=0x%llx (reason=%s){RESET}\n",
                (unsigned long long)HandoffRip, (Reason && Reason[0]) ? Reason : "switch");
            KevlarTelemetry::IncrementBackendSwitches();
            KevlarTelemetry::SetBackendActive("unicorn", (Reason && Reason[0]) ? Reason : "switch");
            KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
            KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
            RunEmulationLoopGuarded(UcBackend, Uc, HandoffRip, R);
            return R;
        }

        Logger::Log("{RED}[WHP] Execution stopped: reason=%u rip=0x%llx err=0x%x detail=%s{RESET}\n",
            (unsigned)Slice.Reason, (unsigned long long)Slice.ExitRip, Slice.RawErrorCode,
            Slice.Detail ? Slice.Detail : "");
        if (!KevlarGlobal::StopRequested) {
            KevlarGlobal::SetStopReason(Slice.Detail ? Slice.Detail : "whp_error");
        }
        R.Ok = false;
        return R;
    }

    RunEmulationLoopGuarded(UcBackend, Uc, EntryPoint, R);
    return R;
}

static void RecordFinalUcRegs(uc_engine* Uc) {
    KevlarBackend::UnicornBackend Backend(Uc);
    std::array<uint64_t, 16> Gprs{};
    Backend.ReadGprs(Gprs);
    std::array<uint64_t, 18> Regs{};
    for (size_t I = 0; I < 16; ++I) Regs[I] = Gprs[I];
    Backend.ReadReg(KevlarBackend::CpuReg::Rip, Regs[16]);
    Backend.ReadReg(KevlarBackend::CpuReg::Rflags, Regs[17]);
    KevlarTelemetry::RecordFinalRegs(Regs);
}

static bool RunEmulationWithHeartbeat(uc_engine* Uc, uint64_t EntryPoint, const char* ModeLabel) {
    Logger::Log("{CYN}%s at 0x%llx (until 0x%llx){RESET}\n", ModeLabel, EntryPoint, SENTINEL_RET_ADDR);

    UnicornEmu::LastObservedRip.store(EntryPoint, std::memory_order_relaxed);

    struct HeartbeatCtx {
        std::atomic<bool> Running{true};
        HANDLE StopEvent = nullptr;
    };
    auto* HbCtx = new HeartbeatCtx();
    HbCtx->StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    HANDLE HeartbeatThread = CreateThread(nullptr, 0, [](LPVOID Param) -> DWORD {
        auto* Ctx = (HeartbeatCtx*)Param;
        LARGE_INTEGER Freq, Start;
        QueryPerformanceFrequency(&Freq);
        QueryPerformanceCounter(&Start);
        while (Ctx->Running.load(std::memory_order_acquire)) {
            if (Ctx->StopEvent && WaitForSingleObject(Ctx->StopEvent, 5000) == WAIT_OBJECT_0)
                break;
            if (!Ctx->StopEvent) {
                Sleep(5000);
            }
            if (!Ctx->Running.load(std::memory_order_acquire)) break;
            UnicornEmu::UpdateKusdTimeValues();
            uint64_t Rip = UnicornEmu::LastObservedRip.load(std::memory_order_relaxed);
            LARGE_INTEGER Now;
            QueryPerformanceCounter(&Now);
            double Elapsed = (double)(Now.QuadPart - Start.QuadPart) / (double)Freq.QuadPart;
            uint64_t DriverRva = (Rip >= DRIVER_BASE_UC) ? (Rip - DRIVER_BASE_UC) : 0;
            Logger::Log("{GRY}[HEARTBEAT %.1fs] RIP=0x%llx (drv+0x%llx){RESET}\n", Elapsed, Rip, DriverRva);

            if (UnicornEmu::IntelCpuSpoofEnabled) {
                static bool PtReported = false;
                if (UnicornEmu::IntelPtMsrActive.load(std::memory_order_relaxed)) {
                    if (!PtReported) {
                        Logger::Log("{RED}[INTEL PT] PT MSR activity detected on emulation thread{RESET}\n");
                        PtReported = true;
                    }
                } else if (((int)Elapsed % 30 == 0)) {
                    Logger::Log("{GRY}[INTEL PT] No PT MSR activity at %.0fs{RESET}\n", Elapsed);
                }
            }
        }
        return 0;
    }, HbCtx, 0, nullptr);

    auto StopHeartbeat = [&]() {
        HbCtx->Running.store(false, std::memory_order_release);
        if (HbCtx->StopEvent) SetEvent(HbCtx->StopEvent);
        if (HeartbeatThread) {
            WaitForSingleObject(HeartbeatThread, 1000);
            CloseHandle(HeartbeatThread);
            HeartbeatThread = nullptr;
        }
        if (HbCtx->StopEvent) {
            CloseHandle(HbCtx->StopEvent);
            HbCtx->StopEvent = nullptr;
        }
        delete HbCtx;
        HbCtx = nullptr;
    };

    struct ScopedPrimaryTid {
        uc_engine* Target;
        explicit ScopedPrimaryTid(uc_engine* U) : Target(U) {
            if (Target == UnicornEmu::PrimaryEngine)
                UnicornEmu::PrimaryEngineActiveTid.store(GetCurrentThreadId(), std::memory_order_release);
        }
        ~ScopedPrimaryTid() {
            if (Target == UnicornEmu::PrimaryEngine)
                UnicornEmu::PrimaryEngineActiveTid.store(0, std::memory_order_release);
        }
    } ActiveGuard(Uc);

    if (KevlarGlobal::GdbPort > 0) {
        if (!GdbStub::Start(Uc, KevlarGlobal::GdbPort, EntryPoint)) {
            StopHeartbeat();
            KevlarGlobal::SetStopReason("gdb_start_failed");
            return false;
        }
        if (UnicornEmu::GetPendingSehResume().Active) {
            EntryPoint = UnicornEmu::GetPendingSehResume().TargetRip;
            UnicornEmu::GetPendingSehResume().Active = false;
        } else {
            uc_reg_read(Uc, UC_X86_REG_RIP, &EntryPoint);
        }
    }

    auto LoopResult = RunEmulationLoop(Uc, EntryPoint);
    UnicornEmu::FlushBatchTelemetry();
    StopHeartbeat();
    RecordFinalUcRegs(Uc);

    if (LoopResult.HostCrash) {
        Logger::Log("{RED}HOST CRASH in primary emulation thread! Exception code: 0x%08x{RESET}\n", LoopResult.ExceptionCode);
        Logger::Log("{RED}  HostExcAddr=0x%llx Info[0]=0x%llx Info[1]=0x%llx{RESET}\n",
            LoopResult.HostExceptionAddr, LoopResult.HostExceptionInfo0, LoopResult.HostExceptionInfo1);
        Logger::Log("{RED}  UC RIP=0x%llx (drv+0x%llx) RSP=0x%llx{RESET}\n", LoopResult.CrashRip,
            LoopResult.CrashRip >= DRIVER_BASE_UC ? LoopResult.CrashRip - DRIVER_BASE_UC : 0, LoopResult.CrashRsp);
        Logger::Log("{RED}  RAX=0x%llx RCX=0x%llx RDX=0x%llx RBX=0x%llx{RESET}\n",
            LoopResult.CrashRax, LoopResult.CrashRcx, LoopResult.CrashRdx, LoopResult.CrashRbx);
        Logger::Log("{RED}  R8=0x%llx R9=0x%llx{RESET}\n", LoopResult.CrashR8, LoopResult.CrashR9);
        KevlarGlobal::SetStopReason("host_crash");
        return false;
    }
    if (!LoopResult.Ok) {
        if (!KevlarGlobal::StopRequested) KevlarGlobal::SetStopReason("emulation_error");
        return false;
    }

    uint64_t Rax = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);

    KevlarTelemetry::SetDriverEntryResult(true, (uint32_t)Rax);
    return true;
}

bool UnicornEmu::StartEmulation(uc_engine* Uc, uint64_t EntryPoint) {
    uint64_t StackTop = STACK_BASE_UC + STACK_SIZE_UC - 0x100;
    uc_reg_write(Uc, UC_X86_REG_RSP, &StackTop);

    uint64_t RetAddr = SENTINEL_RET_ADDR;
    StackTop -= 8;
    uc_mem_write(Uc, StackTop, &RetAddr, 8);
    uc_reg_write(Uc, UC_X86_REG_RSP, &StackTop);

    uint64_t Rcx = DRIVER_OBJ_BASE_UC;
    uint64_t Rdx = REGISTRY_PATH_BASE_UC;
    uc_reg_write(Uc, UC_X86_REG_RCX, &Rcx);
    uc_reg_write(Uc, UC_X86_REG_RDX, &Rdx);

    uint64_t Rflags = 0x10286;
    uc_reg_write(Uc, UC_X86_REG_RFLAGS, &Rflags);

    if (!RunEmulationWithHeartbeat(Uc, EntryPoint, "Starting emulation")) {
        return false;
    }

    bool EntryCompleted = false;
    uint64_t Rax = 0;
    KevlarTelemetry::GetDriverEntryResult(EntryCompleted, Rax);

    if (Rax != 0) {
        uint64_t FinalRip = 0, FinalRsp = 0, FinalRcx = 0, FinalRdx = 0, FinalR8 = 0, FinalRbp = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &FinalRip);
        uc_reg_read(Uc, UC_X86_REG_RSP, &FinalRsp);
        uc_reg_read(Uc, UC_X86_REG_RCX, &FinalRcx);
        uc_reg_read(Uc, UC_X86_REG_RDX, &FinalRdx);
        uc_reg_read(Uc, UC_X86_REG_R8, &FinalR8);
        uc_reg_read(Uc, UC_X86_REG_RBP, &FinalRbp);
        Logger::Log("{RED}[FAIL DIAG] RAX=0x%llx RIP=0x%llx RSP=0x%llx RBP=0x%llx{RESET}\n",
            Rax, FinalRip, FinalRsp, FinalRbp);

        Logger::Log("{RED}[FAIL DIAG] Scanning stack for driver return addresses:{RESET}\n");
        uint64_t StackBase = STACK_BASE_UC;
        uint64_t StackTop2 = STACK_BASE_UC + STACK_SIZE_UC;
        int Found = 0;
        for (uint64_t Scan = FinalRsp; Scan < StackTop2 && Found < 32; Scan += 8) {
            uint64_t StackVal = 0;
            uc_mem_read(Uc, Scan, &StackVal, 8);
            if (StackVal == 0) continue;
            bool InDriver = (StackVal >= DRIVER_BASE_UC && StackVal < DRIVER_BASE_UC + 0x10000000ULL);
            bool InSentinel = (StackVal >= SENTINEL_BASE_UC && StackVal < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE);
            bool InNtos = false;
            for (auto& Mod : MappedSysMods) {
                if (StackVal >= Mod.UcBase && StackVal < Mod.UcBase + Mod.Size) {
                    InNtos = true;
                    break;
                }
            }
            if (InDriver || InSentinel || InNtos) {
                uint64_t Rva = StackVal - DRIVER_BASE_UC;
                std::string Disasm = "";
                if (InDriver) Disasm = DisassembleAt(Uc, StackVal);
                Logger::Log("{GRY}  [SP+0x%llx] 0x%llx %s%s{RESET}\n",
                    Scan - FinalRsp, StackVal,
                    InDriver ? "drv+" : (InSentinel ? "SENTINEL" : "SYSMOD"),
                    InDriver ? std::to_string(Rva).c_str() : "");
                if (InDriver && !Disasm.empty())
                    Logger::Log("{GRY}    -> %s{RESET}\n", Disasm.c_str());
                Found++;
            }
        }
    }

    Logger::Log("{CYN}DriverEntry returned: {WHT}0x%llx{RESET}\n", Rax);
    if (Rax == 0) Logger::Log("{GRN}  STATUS_SUCCESS{RESET}\n");
    else if (Rax == 0xC0000001) Logger::Log("{RED}  STATUS_UNSUCCESSFUL{RESET}\n");
    else if (Rax == 0xC0000002) Logger::Log("{RED}  STATUS_NOT_IMPLEMENTED{RESET}\n");
    else if (Rax == 0xC0000005) Logger::Log("{RED}  STATUS_ACCESS_VIOLATION{RESET}\n");
    else if (Rax == 0xC000000D) Logger::Log("{RED}  STATUS_INVALID_PARAMETER{RESET}\n");
    else if (Rax == 0xC0000022) Logger::Log("{RED}  STATUS_ACCESS_DENIED{RESET}\n");
    else if (Rax == 0xC0000034) Logger::Log("{RED}  STATUS_OBJECT_NAME_NOT_FOUND{RESET}\n");
    else if (Rax == 0xC000007A) Logger::Log("{RED}  STATUS_PROCEDURE_NOT_FOUND{RESET}\n");
    else if (Rax == 0xC00000BB) Logger::Log("{RED}  STATUS_NOT_SUPPORTED{RESET}\n");
    else if (Rax == 0xC0000420) Logger::Log("{RED}  STATUS_ASSERTION_FAILURE{RESET}\n");
    else if (Rax == 0xC0000423) Logger::Log("{RED}  STATUS_CALLBACK_POP_STACK{RESET}\n");
    else if (Rax == 0xC0000424) Logger::Log("{RED}  STATUS_INCOMPATIBLE_DRIVER_BLOCKED{RESET}\n");
    else Logger::Log("{RED}  NTSTATUS 0x%08x{RESET}\n", (uint32_t)Rax);

    Logger::Log("{CYN}Total interrupts: %d{RESET}\n", TotalInterruptCount.load(std::memory_order_relaxed));
    if (TotalInterruptCount.load(std::memory_order_relaxed) > 0) {
        for (int I = 0; I < 256; I++) {
            int Cnt = InterruptCounts[I].load(std::memory_order_relaxed);
            if (Cnt > 0) {
                Logger::Log("{GRY}  INT 0x%02x: %d times{RESET}\n", I, Cnt);
            }
        }
    }
    Logger::Log("{CYN}[NTOS READS FINAL] total=%d hdr=%d rdata=%d pdata=%d idata=%d edata=%d gfids=%d code=%d data=%d nomod=%d{RESET}\n",
        NtoskrnlReadCount.load(std::memory_order_relaxed), NtoskrnlHdrReadCount.load(std::memory_order_relaxed),
        NtoskrnlRdataReadCount.load(std::memory_order_relaxed), NtoskrnlPdataReadCount.load(std::memory_order_relaxed),
        NtoskrnlIdataReadCount.load(std::memory_order_relaxed), NtoskrnlEdataReadCount.load(std::memory_order_relaxed),
        NtoskrnlGfidsReadCount.load(std::memory_order_relaxed), NtoskrnlCodeReadCount.load(std::memory_order_relaxed),
        NtoskrnlDataReadCount.load(std::memory_order_relaxed), NtoskrnlNoModCount.load(std::memory_order_relaxed));
    Logger::Log("{CYN}Export resolutions: %d ordinal reads, %d func addr reads{RESET}\n",
        OrdinalReadCount.load(std::memory_order_relaxed), FuncAddrReadCount.load(std::memory_order_relaxed));
    Logger::Log("{CYN}Last 64 ordinal+funcaddr reads:{RESET}\n");
    {
        int Total = OrdRingIdx.load(std::memory_order_relaxed);
        int DumpStart = (Total > 64) ? Total - 64 : 0;
        for (int I = DumpStart; I < Total; I++) {
            auto& O = OrdRingBuf[I % 64];
            Logger::Log("{GRY}  [%d] ordinal=%d funcRVA=0x%x RIP=0x%llx{RESET}\n",
                I, O.Ordinal, O.FuncRva, O.Rip);
        }
    }

    Logger::Log("{CYN}[DRV SELF-READS FINAL] total=%d hdr=%d iat=%d{RESET}\n",
        DrvSelfReadCount.load(std::memory_order_relaxed),
        DrvSelfHdrReadCount.load(std::memory_order_relaxed),
        DrvSelfIatReadCount.load(std::memory_order_relaxed));

    Logger::Log("{CYN}Last 64 header reads:{RESET}\n");
    {
        int Total = HdrRingIdx.load(std::memory_order_relaxed);
        int DumpStart = (Total > 64) ? Total - 64 : 0;
        for (int I = DumpStart; I < Total; I++) {
            auto& H = HdrRingBuf[I % 64];
            Logger::Log("{GRY}  [%d] RVA=0x%llx size=%d val=0x%llx RIP=0x%llx{RESET}\n",
                I, H.Rva, H.Size, H.Val, H.Rip);
        }
    }

    Logger::Log("{CYN}Last %d SysMod calls:{RESET}\n", SYSMOD_RING_SIZE);
    {
        int Total = SysModRingIdx.load(std::memory_order_relaxed);
        int DumpStart = (Total > SYSMOD_RING_SIZE) ? Total - SYSMOD_RING_SIZE : 0;
        for (int I = DumpStart; I < Total; I++) {
            auto& S = SysModRing[I % SYSMOD_RING_SIZE];
            uint64_t CallerRva = (S.CallerRip >= DRIVER_BASE_UC && S.CallerRip < DRIVER_BASE_UC + 0x10000000ULL)
                ? S.CallerRip - DRIVER_BASE_UC : 0;
            const char* FnName = S.FuncName ? S.FuncName : "";
            if (CallerRva)
                Logger::Log("{GRY}  [%d] %s -> 0x%llx  caller=drv+0x%llx{RESET}\n", I, FnName, S.RetVal, CallerRva);
            else
                Logger::Log("{GRY}  [%d] %s -> 0x%llx  caller=0x%llx{RESET}\n", I, FnName, S.RetVal, S.CallerRip);
        }
    }

    Logger::Log("{CYN}Last 32 edata reads:{RESET}\n");
    int EdataCur = EdataRingIdx.load(std::memory_order_relaxed);
    int Start = (EdataCur > 32) ? EdataCur - 32 : 0;
    for (int I = Start; I < EdataCur; I++) {
        auto& E = EdataRingBuf[I % 32];
        Logger::Log("{GRY}  [%d] RVA=0x%llx size=%d val=0x%llx RIP=0x%llx{RESET}\n",
            I, E.Rva, E.Size, E.Val, E.Rip);
    }

    uint64_t RipTotal = RipRingTotal.load(std::memory_order_relaxed);
    int RipIdx = RipRingIdx.load(std::memory_order_relaxed);
    Logger::Log("{CYN}RIP ring: %llu total instructions, dumping last %d:{RESET}\n", RipTotal, RIP_RING_SIZE);
    if (Rax != 0 && RipIdx > 0) {
        int DumpCount = (RipIdx > RIP_RING_SIZE) ? RIP_RING_SIZE : RipIdx;
        int DumpStart = RipIdx - DumpCount;
        uint64_t PrevRax = 0;
        int RaxChangeCount = 0;
        for (int I = DumpStart; I < RipIdx; I++) {
            auto& R = RipRingBuf[I % RIP_RING_SIZE];
            if (R.Rax != PrevRax || I == DumpStart) {
                uint64_t Rva = R.Rip - DRIVER_BASE_UC;
                std::string Disasm = DisassembleAt(Uc, R.Rip);
                Logger::Log("{MAG}  [%d] RIP=drv+0x%llx RAX=0x%llx %s{RESET}\n",
                    I, Rva, R.Rax, Disasm.c_str());
                PrevRax = R.Rax;
                RaxChangeCount++;
                if (RaxChangeCount > 200) {
                    Logger::Log("{MAG}  ... (truncated, too many RAX changes){RESET}\n");
                    break;
                }
            }
        }
        Logger::Log("{CYN}Last 32 RIP entries:{RESET}\n");
        int Last32Start = RipIdx - 32;
        if (Last32Start < 0) Last32Start = 0;
        for (int I = Last32Start; I < RipIdx; I++) {
            auto& R = RipRingBuf[I % RIP_RING_SIZE];
            uint64_t Rva = R.Rip - DRIVER_BASE_UC;
            std::string Disasm = DisassembleAt(Uc, R.Rip);
            Logger::Log("{GRY}  [%d] drv+0x%llx RAX=0x%llx %s{RESET}\n", I, Rva, R.Rax, Disasm.c_str());
        }
    }

    return true;
}

bool UnicornEmu::ResumeEmulationFromSnapshot(uc_engine* Uc, uint64_t ResumeRip) {
    if (!RunEmulationWithHeartbeat(Uc, ResumeRip, "Resuming emulation from snapshot")) {
        return false;
    }
    bool EntryCompleted = false;
    uint64_t Rax = 0;
    KevlarTelemetry::GetDriverEntryResult(EntryCompleted, Rax);
    Logger::Log("{CYN}Resumed DriverEntry returned: {WHT}0x%llx{RESET}\n", Rax);
    return true;
}
