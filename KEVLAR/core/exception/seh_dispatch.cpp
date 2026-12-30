#include "core/exception/seh_dispatch.h"
#include "core/exception/seh_unwind_helpers.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>
#include <windows.h>
#include <mutex>
#include <utility>
#include <vector>

static std::vector<SehDispatch::ModuleRange> RegisteredModules;
static std::mutex RegisteredModulesLock;

struct WalkedFrameScopeInfo {
    uint8_t* HostBase = nullptr;
    uint64_t UcBase = 0;
    uint64_t ModSize = 0;
    uint32_t ScopeTableRva = 0;
    uint32_t ScopeCheckRva = 0;
    uint64_t EstablishedFrame = 0;
    int Depth = 0;
};

struct PendingFilterState {
    bool Active = false;
    uint64_t InitialFaultRsp = 0;
    uint64_t OriginalRsp = 0;
    uint64_t FaultRip = 0;
    uint64_t FaultAddress = 0;
    uint64_t AccessType = 0;
    uint64_t JumpTarget = 0;
    uint64_t ContextUcAddr = 0;
    uint64_t ExPtrsAddr = 0;
    uint64_t FilterRsp = 0;
    uint32_t ExceptionCode = 0;
    uint64_t EstablishedFrame = 0;
    uint64_t UcBase = 0;
    uint8_t* HostBase = nullptr;
    uint64_t ModSize = 0;
    uint32_t ScopeTableRva = 0;
    uint32_t ScopeCheckRva = 0;
    uint32_t NextScopeIndex = 0;
    uint64_t WalkRip = 0;
    uint64_t WalkRsp = 0;
    int WalkDepth = 0;
    uint64_t UnwoundGprs[16] = {};
    bool HasUnwoundGprs = false;
    std::vector<WalkedFrameScopeInfo> WalkedScopes;
};

struct PendingFinallyState {
    bool Active = false;
    std::vector<std::pair<uint64_t, uint64_t>> Funclets;
    size_t NextIndex = 0;
    uint64_t CallRsp = 0;
    uint64_t TargetJumpTarget = 0;
    uint64_t TargetFrameRsp = 0;
    uint32_t ExceptionCode = 0;
    int TargetWalkDepth = 0;
    uint64_t ContextUcAddr = 0;
    bool HasContextUcAddr = false;
    uint64_t UnwoundGprs[16] = {};
    bool HasUnwoundGprs = false;
};

struct SehTrampolineFrame {
    bool IsFinally = false;
    PendingFilterState Filter = {};
    PendingFinallyState Finally = {};
};

static thread_local std::vector<SehTrampolineFrame> gSehStack;

SehDispatch::ScopedNestedContext::ScopedNestedContext() {
    auto* SavedStack = new std::vector<SehTrampolineFrame>();
    SavedStack->swap(gSehStack);
    Saved = SavedStack;
}

SehDispatch::ScopedNestedContext::~ScopedNestedContext() {
    auto* SavedStack = (std::vector<SehTrampolineFrame>*)Saved;
    if (SavedStack) {
        gSehStack = std::move(*SavedStack);
        delete SavedStack;
        Saved = nullptr;
    }
}

bool SehDispatch::Initialize() {
    {
        std::lock_guard<std::mutex> G(RegisteredModulesLock);
        RegisteredModules.clear();
    }
    gSehStack.clear();
    return true;
}

static bool EnterTargetOrRunFinally(
    uc_engine* Uc,
    uint32_t ExceptionCode,
    uint64_t InitialFaultRsp,
    uint64_t SafeBelowRsp,
    uint64_t TargetFrameRsp,
    uint64_t TargetUcBase,
    uint8_t* TargetHostBase,
    uint64_t TargetModSize,
    uint32_t TargetScopeTableRva,
    uint32_t TargetScopeCheckRva,
    uint32_t TargetMatchedScopeIndex,
    uint64_t TargetEstablishedFrame,
    uint64_t TargetJumpTarget,
    int TargetWalkDepth,
    uint64_t ContextUcAddr,
    bool HasContextUcAddr,
    const uint64_t* UnwoundGprs,
    bool HasUnwoundGprs,
    const std::vector<WalkedFrameScopeInfo>& WalkedScopes)
{
    std::vector<std::pair<uint64_t, uint64_t>> Funclets;
    for (const auto& Frame : WalkedScopes) {
        if (Frame.Depth < TargetWalkDepth && Frame.HostBase && Frame.ScopeTableRva != 0) {
            SehDetail::CollectFinallyHandlersInScope(
                Frame.HostBase, Frame.UcBase, Frame.ModSize, Frame.ScopeTableRva,
                Frame.ScopeCheckRva, 0xFFFFFFFFu, 0xFFFFFFFFu,
                Frame.EstablishedFrame, Funclets);
        }
    }
    if (TargetHostBase && TargetScopeTableRva != 0 && TargetMatchedScopeIndex > 0) {
        uint32_t TargetJumpRva = (TargetJumpTarget >= TargetUcBase)
            ? (uint32_t)(TargetJumpTarget - TargetUcBase)
            : 0xFFFFFFFFu;
        SehDetail::CollectFinallyHandlersInScope(
            TargetHostBase, TargetUcBase, TargetModSize, TargetScopeTableRva,
            TargetScopeCheckRva, TargetMatchedScopeIndex, TargetJumpRva,
            TargetEstablishedFrame, Funclets);
    }

    if (!Funclets.empty()) {
        uint64_t BaseBelow = SafeBelowRsp ? SafeBelowRsp : InitialFaultRsp;
        uint64_t CallRsp = (BaseBelow - 0x80ULL) & ~0xFULL;

        PendingFinallyState Fin = {};
        Fin.Active = true;
        Fin.Funclets = std::move(Funclets);
        Fin.NextIndex = 1;
        Fin.CallRsp = CallRsp;
        Fin.TargetJumpTarget = TargetJumpTarget;
        Fin.TargetFrameRsp = TargetFrameRsp;
        Fin.ExceptionCode = ExceptionCode;
        Fin.TargetWalkDepth = TargetWalkDepth;
        Fin.ContextUcAddr = ContextUcAddr;
        Fin.HasContextUcAddr = HasContextUcAddr;
        if (UnwoundGprs && HasUnwoundGprs) {
            memcpy(Fin.UnwoundGprs, UnwoundGprs, sizeof(Fin.UnwoundGprs));
            Fin.HasUnwoundGprs = true;
        }

        uint64_t FuncletAddr = Fin.Funclets[0].first;
        uint64_t EstFrame = Fin.Funclets[0].second;
        size_t TotalFunclets = Fin.Funclets.size();
        gSehStack.push_back(SehTrampolineFrame{ true, {}, std::move(Fin) });

        uint64_t Abnormal = 1ULL;
        uint64_t TrampolineAddr = EXCEPTION_TRAMPOLINE_UC;
        Logger::Log("{CYN}SEH: running __finally[0/%zu] at 0x%llx (frame=0x%llx){RESET}\n",
            TotalFunclets, FuncletAddr, EstFrame);

        uc_reg_write(Uc, UC_X86_REG_RSP, &CallRsp);
        uc_reg_write(Uc, UC_X86_REG_RCX, &Abnormal);
        uc_reg_write(Uc, UC_X86_REG_RDX, &EstFrame);
        uc_reg_write(Uc, UC_X86_REG_RAX, &FuncletAddr);
        uc_reg_write(Uc, UC_X86_REG_RIP, &TrampolineAddr);
        return true;
    }

    Logger::Log("{GRN}SEH: dispatching to __except at 0x%llx (frame=0x%llx){RESET}\n",
        TargetJumpTarget, TargetEstablishedFrame);

    if (UnwoundGprs && HasUnwoundGprs) {
        SehDetail::WriteNonVolGprs(Uc, UnwoundGprs);
    } else if (TargetWalkDepth == 0 && HasContextUcAddr && ContextUcAddr != 0) {
        SehDetail::RestoreNonVolatileRegs(Uc, ContextUcAddr);
    }

    uc_reg_write(Uc, UC_X86_REG_RIP, &TargetJumpTarget);
    uc_reg_write(Uc, UC_X86_REG_RSP, &TargetFrameRsp);

    uint64_t ExCode64 = (uint64_t)ExceptionCode;
    uc_reg_write(Uc, UC_X86_REG_RAX, &ExCode64);
    return true;
}

static bool DispatchToHandler(
    uc_engine* Uc, uint32_t ExceptionCode, uint64_t FaultAddress, uint64_t AccessType,
    uint64_t OriginalFaultRip, uint64_t InitialFaultRsp, uint64_t HandlerFrameRsp,
    uint64_t UcBase, uint8_t* HostBase, uint64_t ModSize,
    uint32_t ScopeTableRva, uint32_t ScopeCheckRva, uint32_t MatchedScopeIndex,
    uint64_t WalkRip, int WalkDepth,
    uint64_t EstablishedFrame, uint64_t JumpTarget, uint32_t FilterRva,
    const uint64_t* UnwoundGprs,
    const std::vector<WalkedFrameScopeInfo>& WalkedScopes) {

    if (FilterRva != 0) {
        uint64_t FilterAddr = UcBase + FilterRva;
        Logger::Log("{CYN}SEH: executing filter at 0x%llx (frame=0x%llx){RESET}\n", FilterAddr, EstablishedFrame);

        uint64_t ExPtrsAddr = 0, NewRsp = 0;
        if (!SehDetail::BuildExceptionContext(Uc, ExceptionCode, OriginalFaultRip, FaultAddress, AccessType, ExPtrsAddr, NewRsp))
            return false;

        uint64_t OrigRsp = 0;
        uc_reg_read(Uc, UC_X86_REG_RSP, &OrigRsp);

        PendingFilterState Flt = {};
        Flt.Active = true;
        Flt.InitialFaultRsp = InitialFaultRsp;
        Flt.OriginalRsp = HandlerFrameRsp;
        Flt.FaultRip = OriginalFaultRip;
        Flt.FaultAddress = FaultAddress;
        Flt.AccessType = AccessType;
        Flt.JumpTarget = JumpTarget;
        Flt.ContextUcAddr = ((OrigRsp - sizeof(CONTEXT)) & ~0xFULL);
        Flt.ExPtrsAddr = ExPtrsAddr;
        Flt.FilterRsp = NewRsp;
        Flt.ExceptionCode = ExceptionCode;
        Flt.EstablishedFrame = EstablishedFrame;
        Flt.UcBase = UcBase;
        Flt.HostBase = HostBase;
        Flt.ModSize = ModSize;
        Flt.ScopeTableRva = ScopeTableRva;
        Flt.ScopeCheckRva = ScopeCheckRva;
        Flt.NextScopeIndex = MatchedScopeIndex + 1;
        Flt.WalkRip = WalkRip;
        Flt.WalkRsp = HandlerFrameRsp;
        Flt.WalkDepth = WalkDepth;
        Flt.WalkedScopes = WalkedScopes;
        if (UnwoundGprs) {
            memcpy(Flt.UnwoundGprs, UnwoundGprs, sizeof(Flt.UnwoundGprs));
            Flt.HasUnwoundGprs = true;
        } else {
            Flt.HasUnwoundGprs = false;
        }
        gSehStack.push_back(SehTrampolineFrame{ false, std::move(Flt), {} });

        uc_reg_write(Uc, UC_X86_REG_RSP, &NewRsp);
        uc_reg_write(Uc, UC_X86_REG_RCX, &ExPtrsAddr);
        uc_reg_write(Uc, UC_X86_REG_RDX, &EstablishedFrame);
        uc_reg_write(Uc, UC_X86_REG_RAX, &FilterAddr);

        uint64_t TrampolineAddr = EXCEPTION_TRAMPOLINE_UC;
        uc_reg_write(Uc, UC_X86_REG_RIP, &TrampolineAddr);

        Logger::Log("{CYN}SEH: filter trampoline at 0x%llx, ExPtrs=0x%llx, RSP=0x%llx{RESET}\n",
            TrampolineAddr, ExPtrsAddr, NewRsp);
        return true;
    }

    return EnterTargetOrRunFinally(
        Uc, ExceptionCode, InitialFaultRsp, InitialFaultRsp, HandlerFrameRsp,
        UcBase, HostBase, ModSize, ScopeTableRva, ScopeCheckRva, MatchedScopeIndex,
        EstablishedFrame, JumpTarget, WalkDepth,
        0, false, UnwoundGprs, UnwoundGprs != nullptr, WalkedScopes);
}

bool SehDispatch::DispatchException(uc_engine* Uc, uint32_t ExceptionCode, uint64_t FaultAddress, uint64_t AccessType) {
    KevlarTelemetry::RecordSeh();
    if (!UnicornEmu::SehDispatchEnabled) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        Logger::Log("{YEL}SEH DISABLED: code=0x%08x at RIP=0x%llx — falling through{RESET}\n", ExceptionCode, Rip);
        return false;
    }
    uint64_t OriginalRip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &OriginalRip);

    uint64_t OriginalRsp = 0;
    uc_reg_read(Uc, UC_X86_REG_RSP, &OriginalRsp);

    Logger::Log("{MAG}SEH Dispatch: code=0x%08x at RIP=0x%llx fault=0x%llx access=%llu{RESET}\n",
        ExceptionCode, OriginalRip, FaultAddress, (unsigned long long)AccessType);

    if (DIAG_IS_ENABLED()) {
        SehEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.Rip = OriginalRip;
        Ev.ExceptionCode = ExceptionCode;
        Ev.FaultAddress = FaultAddress;
        Ev.FirstChance = 1;
        DiagCenter::Instance().ResolveVaToModule(OriginalRip, Ev.Base.ModuleBase, Ev.Base.ModuleRva, Ev.ModuleName, sizeof(Ev.ModuleName));
        {
            uint64_t TmpBase = 0;
            uint32_t TmpRva = 0;
            DiagCenter::Instance().ResolveVaToModule(OriginalRip, TmpBase, TmpRva, Ev.ModuleName, sizeof(Ev.ModuleName));
            Ev.Base.ModuleBase = TmpBase;
            Ev.Base.ModuleRva = TmpRva;
        }
        uc_reg_read(Uc, UC_X86_REG_RAX, &Ev.GprAX);
        uc_reg_read(Uc, UC_X86_REG_RBX, &Ev.GprBX);
        uc_reg_read(Uc, UC_X86_REG_RCX, &Ev.GprCX);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Ev.GprDX);
        uc_reg_read(Uc, UC_X86_REG_RSI, &Ev.GprSI);
        uc_reg_read(Uc, UC_X86_REG_RDI, &Ev.GprDI);
        uc_reg_read(Uc, UC_X86_REG_RSP, &Ev.GprSP);
        uc_reg_read(Uc, UC_X86_REG_RBP, &Ev.GprBP);
        uc_reg_read(Uc, UC_X86_REG_R8, &Ev.GprR8);
        uc_reg_read(Uc, UC_X86_REG_R9, &Ev.GprR9);
        uc_reg_read(Uc, UC_X86_REG_R10, &Ev.GprR10);
        uc_reg_read(Uc, UC_X86_REG_R11, &Ev.GprR11);
        uc_reg_read(Uc, UC_X86_REG_R12, &Ev.GprR12);
        uc_reg_read(Uc, UC_X86_REG_R13, &Ev.GprR13);
        uc_reg_read(Uc, UC_X86_REG_R14, &Ev.GprR14);
        uc_reg_read(Uc, UC_X86_REG_R15, &Ev.GprR15);
        uint64_t Eflags = 0;
        uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Eflags);
        Ev.Eflags = (uint32_t)Eflags;
        Ev.Hints = (uint8_t)DiagCenter::Instance().ComputePeProbeHint(FaultAddress);
        snprintf(Ev.Reason, sizeof(Ev.Reason), "code=0x%08x", ExceptionCode);
        DIAG_SEH(Ev);
    }

    uint64_t WalkRip = OriginalRip;
    uint64_t WalkRsp = OriginalRsp;
    uint64_t UnwoundGprs[16] = {};
    SehDetail::ReadAllGprs(Uc, UnwoundGprs);
    bool PoppedUnmappedCallTarget = false;
    std::vector<WalkedFrameScopeInfo> WalkedScopes;

    for (int Depth = 0; Depth < kMaxSehFrames; Depth++) {
        uint64_t UcBase = 0, ModSize = 0;
        uint8_t* HostBase = nullptr;
        if (!SehDetail::FindModuleForAddress(WalkRip, UcBase, ModSize, &HostBase)) {
            if (Depth == 0) {
                // Indirect call to unmapped/NULL target (e.g., CALL RAX where RAX == 0):
                // CPU pushed caller's return address onto [WalkRsp]. Pop it to unwind caller frame!
                uint64_t CallerRetAddr = 0;
                if (uc_mem_read(Uc, WalkRsp, &CallerRetAddr, 8) == UC_ERR_OK &&
                    SehDetail::IsValidCodeAddress(CallerRetAddr) &&
                    SehDetail::FindModuleForAddress(CallerRetAddr, UcBase, ModSize, &HostBase)) {
                    Logger::Log("{CYN}SEH walk[0]: RIP 0x%llx outside modules -> popped caller return addr 0x%llx{RESET}\n",
                        WalkRip, CallerRetAddr);
                    WalkRip = CallerRetAddr;
                    WalkRsp += 8;
                    PoppedUnmappedCallTarget = true;
                } else {
                    Logger::Log("{RED}SEH walk[%d]: RIP 0x%llx not in any mapped module{RESET}\n", Depth, WalkRip);
                    return false;
                }
            } else {
                Logger::Log("{RED}SEH walk[%d]: RIP 0x%llx not in any mapped module{RESET}\n", Depth, WalkRip);
                return false;
            }
        }

        uint32_t FrameRva = (uint32_t)(WalkRip - UcBase);
        Logger::Log("{GRY}  SEH walk[%d]: RIP=0x%llx RVA=0x%x RSP=0x%llx{RESET}\n",
            Depth, WalkRip, FrameRva, WalkRsp);

        RUNTIME_FUNCTION_ENTRY* RtFunc = FindRuntimeFunction(HostBase, ModSize, FrameRva);
        if (!RtFunc) {
            Logger::Log("{YEL}  SEH walk[%d]: no RUNTIME_FUNCTION for RVA 0x%x (leaf frame){RESET}\n",
                Depth, FrameRva);

            uint64_t RetAddr = 0;
            if (uc_mem_read(Uc, WalkRsp, &RetAddr, 8) != UC_ERR_OK) {
                Logger::Log("{RED}  SEH walk[%d]: failed to read [RSP]{RESET}\n", Depth);
                return false;
            }

            if (SehDetail::IsValidCodeAddress(RetAddr)) {
                Logger::Log("{GRY}  SEH walk[%d]: leaf -> return addr 0x%llx{RESET}\n", Depth, RetAddr);
                WalkRip = RetAddr;
                WalkRsp += 8;
                continue;
            }

            Logger::Log("{YEL}  SEH walk[%d]: [RSP]=0x%llx invalid, scanning stack for return address{RESET}\n",
                Depth, RetAddr);

            uint64_t ScannedAddr = 0, ScannedRsp = 0;
            if (SehDetail::ScanStackForReturnAddress(Uc, WalkRsp, &ScannedAddr, &ScannedRsp)) {
                Logger::Log("{GRN}  SEH walk[%d]: stack scan found 0x%llx at RSP+0x%llx{RESET}\n",
                    Depth, ScannedAddr, (ScannedRsp - 8) - WalkRsp);
                WalkRip = ScannedAddr;
                WalkRsp = ScannedRsp;
                continue;
            }

            Logger::Log("{RED}  SEH walk[%d]: stack scan found no valid return address{RESET}\n", Depth);
            return false;
        }

        UNWIND_INFO_HEADER* RawUnwindInfo = nullptr;
        uint8_t RawVersion = 0, RawFlags = 0;
        if (!SehDetail::ValidateUnwindInfoHeader(HostBase, ModSize, RtFunc->UnwindInfoAddress,
                &RawUnwindInfo, &RawVersion, &RawFlags, nullptr)) {
            Logger::Log("{RED}  SEH walk[%d]: invalid UNWIND_INFO at RVA 0x%x{RESET}\n", Depth, RtFunc->UnwindInfoAddress);
            return false;
        }
        Logger::Log("{GRY}  SEH walk[%d]: raw RT Begin=0x%x End=0x%x UnwindRVA=0x%x VersionFlags=0x%02x ver=%u rawFlags=0x%x codes=%d{RESET}\n",
            Depth, RtFunc->BeginAddress, RtFunc->EndAddress, RtFunc->UnwindInfoAddress,
            RawUnwindInfo->VersionFlags, (unsigned)RawVersion, RawFlags, RawUnwindInfo->CountOfCodes);

        RUNTIME_FUNCTION_ENTRY* RawRtFunc = RtFunc;
        UNWIND_INFO_HEADER* UnwindInfo = nullptr;
        uint8_t Flags = 0;
        uint32_t ControlPcRva = (Depth == 0 && !PoppedUnmappedCallTarget) ? FrameRva : (FrameRva - 1);
        const uint64_t PreChainRsp = WalkRsp;
        uint64_t PreChainGprs[16];
        memcpy(PreChainGprs, UnwoundGprs, sizeof(PreChainGprs));
        bool MachTerminated = false;
        uint64_t MachRip = 0, MachRsp = 0;
        RtFunc = SehDetail::UnwindChainedPrefix(Uc, HostBase, ModSize, RtFunc, ControlPcRva, WalkRsp, UnwoundGprs,
            &UnwindInfo, &Flags, &MachTerminated, &MachRip, &MachRsp);
        if (MachTerminated) {
            if (!SehDetail::IsValidCodeAddress(MachRip)) {
                return false;
            }
            WalkRip = MachRip;
            WalkRsp = MachRsp;
            continue;
        }
        if (!UnwindInfo || !RtFunc) {
            return false;
        }

        if (RtFunc->BeginAddress != (uint32_t)(WalkRip - UcBase)) {
            Logger::Log("{GRY}  SEH walk[%d]: resolved RUNTIME_FUNCTION Begin=0x%x End=0x%x flags=0x%x{RESET}\n",
                Depth, RtFunc->BeginAddress, RtFunc->EndAddress, Flags);
        }

        const bool InProlog = (RtFunc == RawRtFunc) &&
            SehDetail::IsInProlog(ControlPcRva, RtFunc->BeginAddress, UnwindInfo->SizeOfProlog);
        const bool InEpilog = (RtFunc == RawRtFunc) &&
            ((UnwindInfo->VersionFlags & 0x07u) == 2u) &&
            SehDetail::IsInEpilogV2(HostBase, ModSize, RtFunc, UnwindInfo, ControlPcRva);
        if (!InProlog && !InEpilog && (Flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))) {
            uint32_t AlignedCodesSize = UnwindInfo->CountOfCodes;
            if (AlignedCodesSize & 1) AlignedCodesSize++;

            const uint64_t HandlerFieldOff = (uint64_t)((uint8_t*)(UnwindInfo + 1) - HostBase) +
                (uint64_t)AlignedCodesSize * sizeof(UNWIND_CODE);
            if (HandlerFieldOff + sizeof(uint32_t) <= ModSize) {
                uint32_t HandlerRva = *(uint32_t*)(HostBase + HandlerFieldOff);
                uint32_t ScopeTableRva = (uint32_t)(HandlerFieldOff + sizeof(uint32_t));
                auto HandlerKind = SehDetail::ClassifyLanguageHandler(Uc, HostBase, UcBase, ModSize, HandlerRva, ScopeTableRva);
                if (HandlerKind == SehDetail::LanguageHandlerKind::GsHandlerCheckSeh &&
                    !SehDetail::ValidateScopeTableData(HostBase, ModSize, ScopeTableRva, true)) {
                    HandlerKind = SehDetail::LanguageHandlerKind::GsHandlerCheck;
                }

                if (HandlerKind == SehDetail::LanguageHandlerKind::CSpecificHandler ||
                    HandlerKind == SehDetail::LanguageHandlerKind::GsHandlerCheckSeh) {
                    uint8_t EFrameReg = UnwindInfo->FrameRegisterOffset & 0x0F;
                    uint8_t EFrameOff = (UnwindInfo->FrameRegisterOffset >> 4) & 0x0F;
                    uint64_t EstablishedFrame = (EFrameReg != 0)
                        ? (UnwoundGprs[EFrameReg] - (uint64_t)EFrameOff * 16ULL)
                        : WalkRsp;

                    uint32_t ScopeCheckRva = ControlPcRva;

                    Logger::Log("{MAG}  SEH walk[%d]: handler RVA=0x%x scope RVA=0x%x check RVA=0x%x frame=0x%llx{RESET}\n",
                        Depth, HandlerRva, ScopeTableRva, ScopeCheckRva, EstablishedFrame);

                    uint64_t JumpTarget = 0;
                    uint32_t FilterRva = 0;
                    uint32_t MatchedScopeIndex = 0;
                    if (SehDetail::FindScopeWithFilter(HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, 0, JumpTarget, FilterRva, MatchedScopeIndex)) {
                        const uint32_t JumpRva = (uint32_t)(JumpTarget - UcBase);
                        const bool TargetInRawChunk = (RawRtFunc != RtFunc &&
                            JumpRva >= RawRtFunc->BeginAddress && JumpRva < RawRtFunc->EndAddress);
                        const uint64_t DispatchRsp = TargetInRawChunk ? PreChainRsp : WalkRsp;
                        const uint64_t* DispatchGprs = TargetInRawChunk ? PreChainGprs : UnwoundGprs;
                        const uint64_t DispatchFrame = (TargetInRawChunk && EFrameReg == 0 && UnwindInfo->CountOfCodes == 0)
                            ? PreChainRsp
                            : EstablishedFrame;
                        if (TargetInRawChunk) {
                            WalkedScopes.push_back({ HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, DispatchFrame, Depth });
                            Logger::Log("{GRN}  SEH walk[%d]: found chained chunk handler! scope[%u] jump=0x%llx filter=0x%x rsp=0x%llx{RESET}\n",
                                Depth, MatchedScopeIndex, JumpTarget, FilterRva, DispatchRsp);
                            return DispatchToHandler(Uc, ExceptionCode, FaultAddress, AccessType,
                                OriginalRip, OriginalRsp, DispatchRsp, UcBase, HostBase, ModSize,
                                ScopeTableRva, ScopeCheckRva, MatchedScopeIndex,
                                UcBase + RtFunc->BeginAddress, Depth, DispatchFrame, JumpTarget, FilterRva, DispatchGprs, WalkedScopes);
                        }
                        Logger::Log("{GRN}  SEH walk[%d]: found handler! scope[%u] jump=0x%llx filter=0x%x{RESET}\n",
                            Depth, MatchedScopeIndex, JumpTarget, FilterRva);
                        WalkedScopes.push_back({ HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, EstablishedFrame, Depth });
                        return DispatchToHandler(Uc, ExceptionCode, FaultAddress, AccessType,
                            OriginalRip, OriginalRsp, WalkRsp, UcBase, HostBase, ModSize,
                            ScopeTableRva, ScopeCheckRva, MatchedScopeIndex,
                            UcBase + RtFunc->BeginAddress, Depth, EstablishedFrame, JumpTarget, FilterRva, UnwoundGprs, WalkedScopes);
                    }

                    WalkedScopes.push_back({ HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, EstablishedFrame, Depth });
                    Logger::Log("{GRY}  SEH walk[%d]: no matching scope, continuing walk{RESET}\n", Depth);
                } else {
                    Logger::Log("{GRY}  SEH walk[%d]: skipping non-SCOPE_TABLE handler RVA=0x%x (kind=%d){RESET}\n",
                        Depth, HandlerRva, (int)HandlerKind);
                }
            }
        }

        uint64_t RetAddr = 0, CallerRsp = 0;
        uint32_t PrimaryCtrlRva = (RtFunc == RawRtFunc) ? ControlPcRva : 0xFFFFFFFFu;
        if (!SehDetail::UnwindFrameWithRegs(Uc, HostBase, ModSize, RtFunc, WalkRsp, UnwoundGprs, &RetAddr, &CallerRsp, PrimaryCtrlRva)) {
            Logger::Log("{RED}  SEH walk[%d]: failed to unwind frame{RESET}\n", Depth);
            return false;
        }

        if (SehDetail::IsValidCodeAddress(RetAddr)) {
            Logger::Log("{GRY}  SEH walk[%d]: unwound -> return addr 0x%llx caller RSP=0x%llx{RESET}\n",
                Depth, RetAddr, CallerRsp);
            WalkRip = RetAddr;
            WalkRsp = CallerRsp;
        } else {
            Logger::Log("{YEL}  SEH walk[%d]: unwound return addr 0x%llx invalid, scanning stack{RESET}\n",
                Depth, RetAddr);

            uint64_t ScannedAddr = 0, ScannedRsp = 0;
            if (SehDetail::ScanStackForReturnAddress(Uc, CallerRsp, &ScannedAddr, &ScannedRsp)) {
                Logger::Log("{GRN}  SEH walk[%d]: stack scan found 0x%llx{RESET}\n", Depth, ScannedAddr);
                WalkRip = ScannedAddr;
                WalkRsp = ScannedRsp;
            } else {
                Logger::Log("{RED}  SEH walk[%d]: stack scan found no valid return address{RESET}\n", Depth);
                return false;
            }
        }
    }

    Logger::Log("{RED}SEH: exhausted %d frames without finding handler{RESET}\n", kMaxSehFrames);
    return false;
}

bool SehDispatch::CompleteFilterDispatch(uc_engine* Uc) {
    if (gSehStack.empty())
        return false;

    if (gSehStack.back().IsFinally) {
        auto& Fin = gSehStack.back().Finally;
        if (Fin.NextIndex < Fin.Funclets.size()) {
            size_t Idx = Fin.NextIndex++;
            uint64_t FuncletAddr = Fin.Funclets[Idx].first;
            uint64_t EstFrame = Fin.Funclets[Idx].second;
            uint64_t Abnormal = 1ULL;
            uint64_t TrampolineAddr = EXCEPTION_TRAMPOLINE_UC;
            Logger::Log("{CYN}SEH: running __finally[%zu/%zu] at 0x%llx (frame=0x%llx){RESET}\n",
                Idx, Fin.Funclets.size(), FuncletAddr, EstFrame);

            uc_reg_write(Uc, UC_X86_REG_RSP, &Fin.CallRsp);
            uc_reg_write(Uc, UC_X86_REG_RCX, &Abnormal);
            uc_reg_write(Uc, UC_X86_REG_RDX, &EstFrame);
            uc_reg_write(Uc, UC_X86_REG_RAX, &FuncletAddr);
            uc_reg_write(Uc, UC_X86_REG_RIP, &TrampolineAddr);
            return true;
        }

        PendingFinallyState Done = std::move(Fin);
        gSehStack.pop_back();
        if (Done.HasUnwoundGprs) {
            SehDetail::WriteNonVolGprs(Uc, Done.UnwoundGprs);
        } else if (Done.TargetWalkDepth == 0 && Done.HasContextUcAddr && Done.ContextUcAddr != 0) {
            SehDetail::RestoreNonVolatileRegs(Uc, Done.ContextUcAddr);
        }
        uc_reg_write(Uc, UC_X86_REG_RSP, &Done.TargetFrameRsp);
        uc_reg_write(Uc, UC_X86_REG_RIP, &Done.TargetJumpTarget);
        uint64_t ExCode64 = (uint64_t)Done.ExceptionCode;
        uc_reg_write(Uc, UC_X86_REG_RAX, &ExCode64);
        Logger::Log("{GRN}SEH: __finally chain complete -> jumping to __except at 0x%llx{RESET}\n", Done.TargetJumpTarget);
        return true;
    }

    PendingFilterState Flt = std::move(gSehStack.back().Filter);
    gSehStack.pop_back();

    uint64_t FilterResult = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &FilterResult);
    int32_t Result = (int32_t)FilterResult;

    Logger::Log("{CYN}SEH: filter returned %d{RESET}\n", Result);

    if (Result > 0) {
        uint32_t MatchedIdx = (Flt.NextScopeIndex > 0) ? (Flt.NextScopeIndex - 1) : 0;
        return EnterTargetOrRunFinally(
            Uc, Flt.ExceptionCode,
            Flt.InitialFaultRsp, Flt.FilterRsp,
            Flt.OriginalRsp,
            Flt.UcBase, Flt.HostBase, Flt.ModSize,
            Flt.ScopeTableRva, Flt.ScopeCheckRva,
            MatchedIdx, Flt.EstablishedFrame, Flt.JumpTarget,
            Flt.WalkDepth,
            Flt.ContextUcAddr, true,
            Flt.UnwoundGprs, Flt.HasUnwoundGprs,
            Flt.WalkedScopes);
    }

    if (Result == 0) {
        uint64_t NextJumpTarget = 0;
        uint32_t NextFilterRva = 0;
        uint32_t NextMatchedIndex = 0;
        if (Flt.HostBase && Flt.ScopeTableRva != 0 &&
            SehDetail::FindScopeWithFilter(Flt.HostBase, Flt.UcBase, Flt.ModSize, Flt.ScopeTableRva,
                                Flt.ScopeCheckRva, Flt.NextScopeIndex,
                                NextJumpTarget, NextFilterRva, NextMatchedIndex)) {
            if (NextFilterRva == 0) {
                Logger::Log("{GRN}SEH: EXCEPTION_CONTINUE_SEARCH -> scope[%u] __except at 0x%llx{RESET}\n",
                    NextMatchedIndex, NextJumpTarget);
                return EnterTargetOrRunFinally(
                    Uc, Flt.ExceptionCode,
                    Flt.InitialFaultRsp, Flt.FilterRsp,
                    Flt.OriginalRsp,
                    Flt.UcBase, Flt.HostBase, Flt.ModSize,
                    Flt.ScopeTableRva, Flt.ScopeCheckRva,
                    NextMatchedIndex, Flt.EstablishedFrame, NextJumpTarget,
                    Flt.WalkDepth,
                    Flt.ContextUcAddr, true,
                    Flt.UnwoundGprs, Flt.HasUnwoundGprs,
                    Flt.WalkedScopes);
            }

            if (Flt.HasUnwoundGprs) {
                SehDetail::WriteNonVolGprs(Uc, Flt.UnwoundGprs);
            } else if (Flt.WalkDepth == 0) {
                SehDetail::RestoreNonVolatileRegs(Uc, Flt.ContextUcAddr);
            }

            uint64_t FilterAddr = Flt.UcBase + NextFilterRva;
            Flt.Active = true;
            Flt.JumpTarget = NextJumpTarget;
            Flt.NextScopeIndex = NextMatchedIndex + 1;

            uc_reg_write(Uc, UC_X86_REG_RSP, &Flt.FilterRsp);
            uc_reg_write(Uc, UC_X86_REG_RCX, &Flt.ExPtrsAddr);
            uc_reg_write(Uc, UC_X86_REG_RDX, &Flt.EstablishedFrame);
            uc_reg_write(Uc, UC_X86_REG_RAX, &FilterAddr);
            gSehStack.push_back(SehTrampolineFrame{ false, std::move(Flt), {} });

            uint64_t TrampolineAddr = EXCEPTION_TRAMPOLINE_UC;
            uc_reg_write(Uc, UC_X86_REG_RIP, &TrampolineAddr);

            Logger::Log("{CYN}SEH: EXCEPTION_CONTINUE_SEARCH -> trying scope[%u] filter at 0x%llx{RESET}\n",
                NextMatchedIndex, FilterAddr);
            return true;
        }

        // Continue unwinding outer frames reusing the original fault context
        uint64_t WalkRip = Flt.WalkRip;
        uint64_t WalkRsp = Flt.WalkRsp;
        int WalkDepth = Flt.WalkDepth;

        if (Flt.HostBase && WalkDepth < kMaxSehFrames) {
            uint32_t FrameRva = (uint32_t)(WalkRip - Flt.UcBase);
            RUNTIME_FUNCTION_ENTRY* CurRt = FindRuntimeFunction(Flt.HostBase, Flt.ModSize, FrameRva);
            bool HaveNext = false;
            if (!CurRt) {
                uint64_t RetAddr = 0;
                if (uc_mem_read(Uc, WalkRsp, &RetAddr, 8) == UC_ERR_OK && SehDetail::IsValidCodeAddress(RetAddr)) {
                    WalkRip = RetAddr;
                    WalkRsp += 8;
                    HaveNext = true;
                } else {
                    uint64_t ScannedAddr = 0, ScannedRsp = 0;
                    if (SehDetail::ScanStackForReturnAddress(Uc, WalkRsp, &ScannedAddr, &ScannedRsp)) {
                        WalkRip = ScannedAddr;
                        WalkRsp = ScannedRsp;
                        HaveNext = true;
                    }
                }
            } else {
                UNWIND_INFO_HEADER* UnwindInfo = nullptr;
                uint8_t Flags = 0;
                bool MachDone = false;
                uint64_t MachRip = 0, MachRsp = 0;
                CurRt = SehDetail::UnwindChainedPrefix(Uc, Flt.HostBase, Flt.ModSize, CurRt, 0xFFFFFFFFu, WalkRsp, Flt.UnwoundGprs,
                    &UnwindInfo, &Flags, &MachDone, &MachRip, &MachRsp);
                if (MachDone && SehDetail::IsValidCodeAddress(MachRip)) {
                    WalkRip = MachRip;
                    WalkRsp = MachRsp;
                    HaveNext = true;
                } else if (CurRt) {
                    uint64_t RetAddr = 0, CallerRsp = 0;
                    if (SehDetail::UnwindFrameWithRegs(Uc, Flt.HostBase, Flt.ModSize, CurRt, WalkRsp, Flt.UnwoundGprs, &RetAddr, &CallerRsp)) {
                        if (SehDetail::IsValidCodeAddress(RetAddr)) {
                            WalkRip = RetAddr;
                            WalkRsp = CallerRsp;
                            HaveNext = true;
                        } else {
                            uint64_t ScannedAddr = 0, ScannedRsp = 0;
                            if (SehDetail::ScanStackForReturnAddress(Uc, CallerRsp, &ScannedAddr, &ScannedRsp)) {
                                WalkRip = ScannedAddr;
                                WalkRsp = ScannedRsp;
                                HaveNext = true;
                            }
                        }
                    }
                }
            }

            if (HaveNext) {
                for (int Depth = WalkDepth + 1; Depth < kMaxSehFrames; Depth++) {
                    uint64_t UcBase = 0, ModSize = 0;
                    uint8_t* HostBase = nullptr;
                    if (!SehDetail::FindModuleForAddress(WalkRip, UcBase, ModSize, &HostBase)) break;
                    uint32_t CurRva = (uint32_t)(WalkRip - UcBase);
                    RUNTIME_FUNCTION_ENTRY* RtFunc = FindRuntimeFunction(HostBase, ModSize, CurRva);
                    if (!RtFunc) {
                        uint64_t RetAddr = 0;
                        if (uc_mem_read(Uc, WalkRsp, &RetAddr, 8) != UC_ERR_OK) break;
                        if (SehDetail::IsValidCodeAddress(RetAddr)) {
                            WalkRip = RetAddr;
                            WalkRsp += 8;
                            continue;
                        }
                        uint64_t ScannedAddr = 0, ScannedRsp = 0;
                        if (SehDetail::ScanStackForReturnAddress(Uc, WalkRsp, &ScannedAddr, &ScannedRsp)) {
                            WalkRip = ScannedAddr;
                            WalkRsp = ScannedRsp;
                            continue;
                        }
                        break;
                    }

                    RUNTIME_FUNCTION_ENTRY* RawRtFunc = RtFunc;
                    UNWIND_INFO_HEADER* UnwindInfo = nullptr;
                    uint8_t Flags = 0;
                    uint32_t ScopeCheckRva = (CurRva > 0) ? (CurRva - 1) : 0;
                    const uint64_t PreChainRsp = WalkRsp;
                    uint64_t PreChainGprs[16];
                    memcpy(PreChainGprs, Flt.UnwoundGprs, sizeof(PreChainGprs));
                    bool MachDone = false;
                    uint64_t MachRip = 0, MachRsp = 0;
                    RtFunc = SehDetail::UnwindChainedPrefix(Uc, HostBase, ModSize, RtFunc, ScopeCheckRva, WalkRsp, Flt.UnwoundGprs,
                        &UnwindInfo, &Flags, &MachDone, &MachRip, &MachRsp);
                    if (MachDone) {
                        if (!SehDetail::IsValidCodeAddress(MachRip)) break;
                        WalkRip = MachRip;
                        WalkRsp = MachRsp;
                        continue;
                    }
                    if (!UnwindInfo || !RtFunc) break;
                    const bool InProlog = (RtFunc == RawRtFunc) &&
                        SehDetail::IsInProlog(ScopeCheckRva, RtFunc->BeginAddress, UnwindInfo->SizeOfProlog);
                    const bool InEpilog = (RtFunc == RawRtFunc) &&
                        ((UnwindInfo->VersionFlags & 0x07u) == 2u) &&
                        SehDetail::IsInEpilogV2(HostBase, ModSize, RtFunc, UnwindInfo, ScopeCheckRva);
                    if (!InProlog && !InEpilog && (Flags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER))) {
                        uint32_t AlignedCodesSize = UnwindInfo->CountOfCodes;
                        if (AlignedCodesSize & 1) AlignedCodesSize++;
                        const uint64_t HandlerFieldOff = (uint64_t)((uint8_t*)(UnwindInfo + 1) - HostBase) +
                            (uint64_t)AlignedCodesSize * sizeof(UNWIND_CODE);
                        if (HandlerFieldOff + sizeof(uint32_t) <= ModSize) {
                            uint32_t HandlerRva = *(uint32_t*)(HostBase + HandlerFieldOff);
                            uint32_t ScopeTableRva = (uint32_t)(HandlerFieldOff + sizeof(uint32_t));
                            auto HandlerKind = SehDetail::ClassifyLanguageHandler(Uc, HostBase, UcBase, ModSize, HandlerRva, ScopeTableRva);
                            if (HandlerKind == SehDetail::LanguageHandlerKind::GsHandlerCheckSeh &&
                                !SehDetail::ValidateScopeTableData(HostBase, ModSize, ScopeTableRva, true)) {
                                HandlerKind = SehDetail::LanguageHandlerKind::GsHandlerCheck;
                            }
                            if (HandlerKind == SehDetail::LanguageHandlerKind::CSpecificHandler ||
                                HandlerKind == SehDetail::LanguageHandlerKind::GsHandlerCheckSeh) {
                                uint8_t EFrameReg = UnwindInfo->FrameRegisterOffset & 0x0F;
                                uint8_t EFrameOff = (UnwindInfo->FrameRegisterOffset >> 4) & 0x0F;
                                uint64_t EstablishedFrame = (EFrameReg != 0 && Flt.HasUnwoundGprs)
                                    ? (Flt.UnwoundGprs[EFrameReg] - (uint64_t)EFrameOff * 16ULL)
                                    : WalkRsp;
                                uint32_t OuterMatched = 0;
                                if (SehDetail::FindScopeWithFilter(HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, 0,
                                                        NextJumpTarget, NextFilterRva, OuterMatched)) {
                                    const uint32_t JumpRva = (uint32_t)(NextJumpTarget - UcBase);
                                    const bool TargetInRawChunk = (RawRtFunc != RtFunc &&
                                        JumpRva >= RawRtFunc->BeginAddress && JumpRva < RawRtFunc->EndAddress);
                                    const uint64_t DispatchRsp = TargetInRawChunk ? PreChainRsp : WalkRsp;
                                    const uint64_t* DispatchGprs = TargetInRawChunk ? PreChainGprs : Flt.UnwoundGprs;
                                    const uint64_t DispatchFrame = (TargetInRawChunk && EFrameReg == 0 && UnwindInfo->CountOfCodes == 0)
                                        ? PreChainRsp
                                        : EstablishedFrame;
                                    Flt.WalkedScopes.push_back({ HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, DispatchFrame, Depth });
                                    if (NextFilterRva == 0) {
                                        Logger::Log("{GRN}SEH: EXCEPTION_CONTINUE_SEARCH -> outer frame[%d] __except at 0x%llx{RESET}\n",
                                            Depth, NextJumpTarget);
                                        return EnterTargetOrRunFinally(
                                            Uc, Flt.ExceptionCode,
                                            Flt.InitialFaultRsp, Flt.FilterRsp,
                                            DispatchRsp,
                                            UcBase, HostBase, ModSize,
                                            ScopeTableRva, ScopeCheckRva,
                                            OuterMatched, DispatchFrame, NextJumpTarget,
                                            Depth,
                                            Flt.ContextUcAddr, true,
                                            DispatchGprs, Flt.HasUnwoundGprs,
                                            Flt.WalkedScopes);
                                    }
                                    uint64_t FilterAddr = UcBase + NextFilterRva;
                                    Flt.Active = true;
                                    Flt.OriginalRsp = DispatchRsp;
                                    if (TargetInRawChunk) memcpy(Flt.UnwoundGprs, PreChainGprs, sizeof(Flt.UnwoundGprs));
                                    Flt.JumpTarget = NextJumpTarget;
                                    Flt.EstablishedFrame = DispatchFrame;
                                    Flt.UcBase = UcBase;
                                    Flt.HostBase = HostBase;
                                    Flt.ModSize = ModSize;
                                    Flt.ScopeTableRva = ScopeTableRva;
                                    Flt.ScopeCheckRva = ScopeCheckRva;
                                    Flt.NextScopeIndex = OuterMatched + 1;
                                    Flt.WalkRip = UcBase + RtFunc->BeginAddress;
                                    Flt.WalkRsp = WalkRsp;
                                    Flt.WalkDepth = Depth;

                                    uc_reg_write(Uc, UC_X86_REG_RSP, &Flt.FilterRsp);
                                    uc_reg_write(Uc, UC_X86_REG_RCX, &Flt.ExPtrsAddr);
                                    uc_reg_write(Uc, UC_X86_REG_RDX, &EstablishedFrame);
                                    uc_reg_write(Uc, UC_X86_REG_RAX, &FilterAddr);
                                    gSehStack.push_back(SehTrampolineFrame{ false, std::move(Flt), {} });

                                    uint64_t TrampolineAddr = EXCEPTION_TRAMPOLINE_UC;
                                    uc_reg_write(Uc, UC_X86_REG_RIP, &TrampolineAddr);

                                    Logger::Log("{CYN}SEH: EXCEPTION_CONTINUE_SEARCH -> outer frame[%d] scope[%u] filter at 0x%llx{RESET}\n",
                                        Depth, OuterMatched, FilterAddr);
                                    return true;
                                }
                                Flt.WalkedScopes.push_back({ HostBase, UcBase, ModSize, ScopeTableRva, ScopeCheckRva, EstablishedFrame, Depth });
                            }
                        }
                    }

                    uint64_t RetAddr = 0, CallerRsp = 0;
                    if (!SehDetail::UnwindFrameWithRegs(Uc, HostBase, ModSize, RtFunc, WalkRsp, Flt.UnwoundGprs, &RetAddr, &CallerRsp, ScopeCheckRva)) break;
                    if (SehDetail::IsValidCodeAddress(RetAddr)) {
                        WalkRip = RetAddr;
                        WalkRsp = CallerRsp;
                    } else {
                        uint64_t ScannedAddr = 0, ScannedRsp = 0;
                        if (SehDetail::ScanStackForReturnAddress(Uc, CallerRsp, &ScannedAddr, &ScannedRsp)) {
                            WalkRip = ScannedAddr;
                            WalkRsp = ScannedRsp;
                        } else {
                            break;
                        }
                    }
                }
            }
        }

        Logger::Log("{RED}SEH: EXCEPTION_CONTINUE_SEARCH - no further handlers available{RESET}\n");
        uc_reg_write(Uc, UC_X86_REG_RSP, &Flt.OriginalRsp);
        return false;
    }

    if (Result < 0) {
        Logger::Log("{GRN}SEH: EXCEPTION_CONTINUE_EXECUTION -> returning to 0x%llx{RESET}\n", Flt.FaultRip);

        CONTEXT RestoredCtx;
        if (uc_mem_read(Uc, Flt.ContextUcAddr, &RestoredCtx, sizeof(CONTEXT)) != UC_ERR_OK) {
            return false;
        }

        uc_reg_write(Uc, UC_X86_REG_RAX, &RestoredCtx.Rax);
        uc_reg_write(Uc, UC_X86_REG_RCX, &RestoredCtx.Rcx);
        uc_reg_write(Uc, UC_X86_REG_RDX, &RestoredCtx.Rdx);
        uc_reg_write(Uc, UC_X86_REG_RBX, &RestoredCtx.Rbx);
        uc_reg_write(Uc, UC_X86_REG_RSP, &RestoredCtx.Rsp);
        uc_reg_write(Uc, UC_X86_REG_RBP, &RestoredCtx.Rbp);
        uc_reg_write(Uc, UC_X86_REG_RSI, &RestoredCtx.Rsi);
        uc_reg_write(Uc, UC_X86_REG_RDI, &RestoredCtx.Rdi);
        uc_reg_write(Uc, UC_X86_REG_R8, &RestoredCtx.R8);
        uc_reg_write(Uc, UC_X86_REG_R9, &RestoredCtx.R9);
        uc_reg_write(Uc, UC_X86_REG_R10, &RestoredCtx.R10);
        uc_reg_write(Uc, UC_X86_REG_R11, &RestoredCtx.R11);
        uc_reg_write(Uc, UC_X86_REG_R12, &RestoredCtx.R12);
        uc_reg_write(Uc, UC_X86_REG_R13, &RestoredCtx.R13);
        uc_reg_write(Uc, UC_X86_REG_R14, &RestoredCtx.R14);
        uc_reg_write(Uc, UC_X86_REG_R15, &RestoredCtx.R15);

        uc_reg_write(Uc, UC_X86_REG_DR0, &RestoredCtx.Dr0);
        uc_reg_write(Uc, UC_X86_REG_DR1, &RestoredCtx.Dr1);
        uc_reg_write(Uc, UC_X86_REG_DR2, &RestoredCtx.Dr2);
        uc_reg_write(Uc, UC_X86_REG_DR3, &RestoredCtx.Dr3);
        uc_reg_write(Uc, UC_X86_REG_DR6, &RestoredCtx.Dr6);
        uc_reg_write(Uc, UC_X86_REG_DR7, &RestoredCtx.Dr7);

        uint32_t MxCsr = RestoredCtx.MxCsr;
        uc_reg_write(Uc, UC_X86_REG_MXCSR, &MxCsr);
        static const int kXmmIds[16] = {
            UC_X86_REG_XMM0, UC_X86_REG_XMM1, UC_X86_REG_XMM2, UC_X86_REG_XMM3,
            UC_X86_REG_XMM4, UC_X86_REG_XMM5, UC_X86_REG_XMM6, UC_X86_REG_XMM7,
            UC_X86_REG_XMM8, UC_X86_REG_XMM9, UC_X86_REG_XMM10, UC_X86_REG_XMM11,
            UC_X86_REG_XMM12, UC_X86_REG_XMM13, UC_X86_REG_XMM14, UC_X86_REG_XMM15,
        };
        const M128A* XmmIn = &RestoredCtx.Xmm0;
        for (int X = 0; X < 16; ++X) {
            uc_reg_write(Uc, kXmmIds[X], &XmmIn[X]);
        }

        uint64_t RestoredRflags = (uint64_t)RestoredCtx.EFlags;
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &RestoredRflags);

        uint64_t RestoredRip = RestoredCtx.Rip;
        uc_reg_write(Uc, UC_X86_REG_RIP, &RestoredRip);

        return true;
    }

    Logger::Log("{RED}SEH: EXCEPTION_CONTINUE_SEARCH - no further handlers available{RESET}\n");
    uc_reg_write(Uc, UC_X86_REG_RSP, &Flt.OriginalRsp);
    return false;
}

bool SehDispatch::IsPendingFilterDispatch() {
    return !gSehStack.empty();
}
