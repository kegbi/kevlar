#include "core/exec/unicorn_backend.h"

#include "core/exec/instruction_emulator.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/x64_regs.h"

#include <cstring>

namespace KevlarBackend {

namespace {

bool MapCpuRegToUc(CpuReg Reg, int& OutUcReg, bool& OutIsSeg16, bool& OutIsMsr, uint32_t& OutMsrId) {
    OutUcReg = 0;
    OutIsSeg16 = false;
    OutIsMsr = false;
    OutMsrId = 0;
    switch (Reg) {
    case CpuReg::Rax: OutUcReg = UC_X86_REG_RAX; return true;
    case CpuReg::Rbx: OutUcReg = UC_X86_REG_RBX; return true;
    case CpuReg::Rcx: OutUcReg = UC_X86_REG_RCX; return true;
    case CpuReg::Rdx: OutUcReg = UC_X86_REG_RDX; return true;
    case CpuReg::Rsi: OutUcReg = UC_X86_REG_RSI; return true;
    case CpuReg::Rdi: OutUcReg = UC_X86_REG_RDI; return true;
    case CpuReg::Rbp: OutUcReg = UC_X86_REG_RBP; return true;
    case CpuReg::Rsp: OutUcReg = UC_X86_REG_RSP; return true;
    case CpuReg::R8:  OutUcReg = UC_X86_REG_R8;  return true;
    case CpuReg::R9:  OutUcReg = UC_X86_REG_R9;  return true;
    case CpuReg::R10: OutUcReg = UC_X86_REG_R10; return true;
    case CpuReg::R11: OutUcReg = UC_X86_REG_R11; return true;
    case CpuReg::R12: OutUcReg = UC_X86_REG_R12; return true;
    case CpuReg::R13: OutUcReg = UC_X86_REG_R13; return true;
    case CpuReg::R14: OutUcReg = UC_X86_REG_R14; return true;
    case CpuReg::R15: OutUcReg = UC_X86_REG_R15; return true;
    case CpuReg::Rip: OutUcReg = UC_X86_REG_RIP; return true;
    case CpuReg::Rflags: OutUcReg = UC_X86_REG_RFLAGS; return true;
    case CpuReg::Cr0: OutUcReg = UC_X86_REG_CR0; return true;
    case CpuReg::Cr2: OutUcReg = UC_X86_REG_CR2; return true;
    case CpuReg::Cr3: OutUcReg = UC_X86_REG_CR3; return true;
    case CpuReg::Cr4: OutUcReg = UC_X86_REG_CR4; return true;
    case CpuReg::Cr8: OutUcReg = UC_X86_REG_CR8; return true;
    case CpuReg::Dr0: OutUcReg = UC_X86_REG_DR0; return true;
    case CpuReg::Dr1: OutUcReg = UC_X86_REG_DR1; return true;
    case CpuReg::Dr2: OutUcReg = UC_X86_REG_DR2; return true;
    case CpuReg::Dr3: OutUcReg = UC_X86_REG_DR3; return true;
    case CpuReg::Dr4: OutUcReg = UC_X86_REG_DR4; return true;
    case CpuReg::Dr5: OutUcReg = UC_X86_REG_DR5; return true;
    case CpuReg::Dr6: OutUcReg = UC_X86_REG_DR6; return true;
    case CpuReg::Dr7: OutUcReg = UC_X86_REG_DR7; return true;
    case CpuReg::Cs:   OutUcReg = UC_X86_REG_CS;   OutIsSeg16 = true; return true;
    case CpuReg::Ds:   OutUcReg = UC_X86_REG_DS;   OutIsSeg16 = true; return true;
    case CpuReg::Es:   OutUcReg = UC_X86_REG_ES;   OutIsSeg16 = true; return true;
    case CpuReg::Fs:   OutUcReg = UC_X86_REG_FS;   OutIsSeg16 = true; return true;
    case CpuReg::Gs:   OutUcReg = UC_X86_REG_GS;   OutIsSeg16 = true; return true;
    case CpuReg::Ss:   OutUcReg = UC_X86_REG_SS;   OutIsSeg16 = true; return true;
    case CpuReg::Tr:   OutUcReg = UC_X86_REG_TR;   OutIsSeg16 = true; return true;
    case CpuReg::Ldtr: OutUcReg = UC_X86_REG_LDTR; OutIsSeg16 = true; return true;
    case CpuReg::FsBase: OutUcReg = UC_X86_REG_FS_BASE; return true;
    case CpuReg::GsBase: OutUcReg = UC_X86_REG_GS_BASE; return true;
    case CpuReg::KernelGsBase: OutIsMsr = true; OutMsrId = 0xC0000102u; return true;
    case CpuReg::Efer:         OutIsMsr = true; OutMsrId = 0xC0000080u; return true;
    case CpuReg::MxCsr: OutUcReg = UC_X86_REG_MXCSR; return true;
    case CpuReg::Xcr0: return false;
    }
    return false;
}

bool ReadMsr(uc_engine* Uc, uint32_t MsrId, uint64_t& OutVal) {
    uc_x86_msr M{ MsrId, 0 };
    if (uc_reg_read(Uc, UC_X86_REG_MSR, &M) != UC_ERR_OK) return false;
    OutVal = M.value;
    return true;
}

bool WriteMsr(uc_engine* Uc, uint32_t MsrId, uint64_t Val) {
    uc_x86_msr M{ MsrId, Val };
    return uc_reg_write(Uc, UC_X86_REG_MSR, &M) == UC_ERR_OK;
}

} // namespace

bool UnicornBackend::ReadReg(CpuReg Reg, uint64_t& OutVal) const {
    if (!Uc) return false;
    if (Reg == CpuReg::Xcr0) {
        OutVal = InsnEmulator::GetEngineXcr0(Uc);
        return true;
    }
    int UcReg = 0;
    bool IsSeg16 = false;
    bool IsMsr = false;
    uint32_t MsrId = 0;
    if (!MapCpuRegToUc(Reg, UcReg, IsSeg16, IsMsr, MsrId)) return false;
    if (IsMsr) return ReadMsr(Uc, MsrId, OutVal);
    if (IsSeg16) {
        uint16_t Sel = 0;
        if (uc_reg_read(Uc, UcReg, &Sel) != UC_ERR_OK) return false;
        OutVal = Sel;
        return true;
    }
    if (Reg == CpuReg::MxCsr) {
        uint32_t Mx = 0;
        if (uc_reg_read(Uc, UcReg, &Mx) != UC_ERR_OK) return false;
        OutVal = Mx;
        return true;
    }
    OutVal = 0;
    return uc_reg_read(Uc, UcReg, &OutVal) == UC_ERR_OK;
}

bool UnicornBackend::WriteReg(CpuReg Reg, uint64_t Val) {
    if (!Uc) return false;
    if (Reg == CpuReg::Xcr0) {
        InsnEmulator::SetEngineXcr0(Uc, Val);
        return true;
    }
    int UcReg = 0;
    bool IsSeg16 = false;
    bool IsMsr = false;
    uint32_t MsrId = 0;
    if (!MapCpuRegToUc(Reg, UcReg, IsSeg16, IsMsr, MsrId)) return false;
    if (IsMsr) return WriteMsr(Uc, MsrId, Val);
    if (IsSeg16) {
        uint16_t Sel = static_cast<uint16_t>(Val);
        return uc_reg_write(Uc, UcReg, &Sel) == UC_ERR_OK;
    }
    if (Reg == CpuReg::MxCsr) {
        uint32_t Mx = static_cast<uint32_t>(Val);
        return uc_reg_write(Uc, UcReg, &Mx) == UC_ERR_OK;
    }
    return uc_reg_write(Uc, UcReg, &Val) == UC_ERR_OK;
}

bool UnicornBackend::ReadGprs(std::array<uint64_t, 16>& Out) const {
    if (!Uc) return false;
    UnicornRegs::GprSnapshot Snap{};
    if (!UnicornRegs::ReadGprs(Uc, Snap)) return false;
    std::memcpy(Out.data(), Snap.Val, sizeof(Snap.Val));
    return true;
}

bool UnicornBackend::WriteGprs(const std::array<uint64_t, 16>& In) {
    if (!Uc) return false;
    UnicornRegs::GprSnapshot Snap{};
    std::memcpy(Snap.Val, In.data(), sizeof(Snap.Val));
    return UnicornRegs::WriteGprs(Uc, Snap);
}

bool UnicornBackend::ReadMem(uint64_t GuestVa, void* OutBuf, size_t Size) const {
    if (!Uc || (!OutBuf && Size > 0)) return false;
    return uc_mem_read(Uc, GuestVa, OutBuf, Size) == UC_ERR_OK;
}

bool UnicornBackend::WriteMem(uint64_t GuestVa, const void* InBuf, size_t Size) {
    if (!Uc || (!InBuf && Size > 0)) return false;
    return uc_mem_write(Uc, GuestVa, InBuf, Size) == UC_ERR_OK;
}

bool UnicornBackend::MapHostMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot, void* HostPtr) {
    if (!Uc || !HostPtr || Size == 0) return false;
    return uc_mem_map_ptr(Uc, GuestAddr, Size, ToProtMask(Prot), HostPtr) == UC_ERR_OK;
}

bool UnicornBackend::UnmapMemory(uint64_t GuestAddr, uint64_t Size) {
    if (!Uc || Size == 0) return false;
    return uc_mem_unmap(Uc, GuestAddr, Size) == UC_ERR_OK;
}

bool UnicornBackend::ProtectMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot) {
    if (!Uc || Size == 0) return false;
    return uc_mem_protect(Uc, GuestAddr, Size, ToProtMask(Prot)) == UC_ERR_OK;
}

RunSliceResult UnicornBackend::RunSlice(uint64_t StartRip, uint64_t UntilRip, uint64_t TimeoutUs, size_t MaxInsns) {
    RunSliceResult Res{};
    if (!Uc) {
        Res.Reason = RunExitReason::Error;
        Res.RawErrorCode = static_cast<uint32_t>(UC_ERR_HANDLE);
        Res.Detail = uc_strerror(UC_ERR_HANDLE);
        return Res;
    }
    const uc_err Err = uc_emu_start(Uc, StartRip, UntilRip, TimeoutUs, MaxInsns);
    uint64_t ExitRip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &ExitRip);
    Res.ExitRip = ExitRip;
    Res.RawErrorCode = static_cast<uint32_t>(Err);
    Res.Detail = uc_strerror(Err);
    switch (Err) {
    case UC_ERR_OK:
        Res.Reason = (ExitRip == UntilRip) ? RunExitReason::Completed : RunExitReason::Stopped;
        break;
    case UC_ERR_INSN_INVALID:
        Res.Reason = RunExitReason::InsnInvalid;
        break;
    case UC_ERR_READ_UNMAPPED:
    case UC_ERR_WRITE_UNMAPPED:
    case UC_ERR_FETCH_UNMAPPED:
    case UC_ERR_READ_PROT:
    case UC_ERR_WRITE_PROT:
    case UC_ERR_FETCH_PROT:
        Res.Reason = RunExitReason::MemoryFault;
        break;
    case UC_ERR_EXCEPTION:
        Res.Reason = RunExitReason::Exception;
        break;
    default:
        Res.Reason = RunExitReason::Error;
        break;
    }
    return Res;
}

void UnicornBackend::Stop() {
    if (Uc) uc_emu_stop(Uc);
}

void UnicornBackend::FlushTlb() {
    if (Uc) uc_ctl_flush_tb(Uc);
}

bool UnicornBackend::ExportState(GuestCpuState& Out) const {
    if (!Uc) return false;
    Out.ResetDefaults();
    (void)ReadGprs(Out.Gpr);
    uc_reg_read(Uc, UC_X86_REG_RIP, &Out.Rip);
    uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Out.Rflags);

    auto ReadSeg = [&](int UcId, SegmentReg& Seg) {
        uint16_t Sel = 0;
        if (uc_reg_read(Uc, UcId, &Sel) == UC_ERR_OK) Seg.Selector = Sel;
    };
    ReadSeg(UC_X86_REG_CS, Out.Cs);
    ReadSeg(UC_X86_REG_DS, Out.Ds);
    ReadSeg(UC_X86_REG_ES, Out.Es);
    ReadSeg(UC_X86_REG_FS, Out.Fs);
    ReadSeg(UC_X86_REG_GS, Out.Gs);
    ReadSeg(UC_X86_REG_SS, Out.Ss);
    ReadSeg(UC_X86_REG_TR, Out.Tr);
    ReadSeg(UC_X86_REG_LDTR, Out.Ldtr);

    uc_x86_mmr Mmr{};
    if (uc_reg_read(Uc, UC_X86_REG_GDTR, &Mmr) == UC_ERR_OK) {
        Out.Gdtr.Base = Mmr.base;
        Out.Gdtr.Limit = static_cast<uint16_t>(Mmr.limit);
    }
    Mmr = {};
    if (uc_reg_read(Uc, UC_X86_REG_IDTR, &Mmr) == UC_ERR_OK) {
        Out.Idtr.Base = Mmr.base;
        Out.Idtr.Limit = static_cast<uint16_t>(Mmr.limit);
    }

    uc_reg_read(Uc, UC_X86_REG_FS_BASE, &Out.FsBase);
    uc_reg_read(Uc, UC_X86_REG_GS_BASE, &Out.GsBase);
    Out.Fs.Base = Out.FsBase;
    Out.Gs.Base = Out.GsBase;

    uc_reg_read(Uc, UC_X86_REG_CR0, &Out.Cr0);
    uc_reg_read(Uc, UC_X86_REG_CR2, &Out.Cr2);
    uc_reg_read(Uc, UC_X86_REG_CR3, &Out.Cr3);
    uc_reg_read(Uc, UC_X86_REG_CR4, &Out.Cr4);
    uc_reg_read(Uc, UC_X86_REG_CR8, &Out.Cr8);
    Out.Irql = UnicornEmu::GetEngineIrql(Uc);

    static const int kDrIds[8] = {
        UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
        UC_X86_REG_DR4, UC_X86_REG_DR5, UC_X86_REG_DR6, UC_X86_REG_DR7
    };
    for (int I = 0; I < 8; ++I) uc_reg_read(Uc, kDrIds[I], &Out.Dr[I]);

    Out.Xcr0 = InsnEmulator::GetEngineXcr0(Uc);
    uc_reg_read(Uc, UC_X86_REG_MXCSR, &Out.MxCsr);

    auto ReadMsrOrGlobal = [&](uint32_t MsrId, uint64_t& OutVal) {
        uint64_t Stored = 0;
        if (UnicornEmu::TryGetMsrValue(Uc, MsrId, Stored)) {
            OutVal = Stored;
            return;
        }
        (void)ReadMsr(Uc, MsrId, OutVal);
    };
    (void)ReadMsr(Uc, 0xC0000080u, Out.Efer);
    ReadMsrOrGlobal(0xC0000081u, Out.Star);
    ReadMsrOrGlobal(0xC0000082u, Out.Lstar);
    ReadMsrOrGlobal(0xC0000083u, Out.Cstar);
    ReadMsrOrGlobal(0xC0000084u, Out.Sfmask);
    ReadMsrOrGlobal(0xC0000102u, Out.KernelGsBase);
    ReadMsrOrGlobal(0xC0000103u, Out.TscAux);
    (void)ReadMsr(Uc, 0x1Bu, Out.ApicBase);
    ReadMsrOrGlobal(0x277u, Out.Pat);
    ReadMsrOrGlobal(0x174u, Out.SysenterCs);
    ReadMsrOrGlobal(0x175u, Out.SysenterEsp);
    ReadMsrOrGlobal(0x176u, Out.SysenterEip);

    bool YmmOk = true;
    for (int I = 0; I < 16; ++I) {
        uint8_t Ymm[32] = {};
        if (uc_reg_read(Uc, UC_X86_REG_YMM0 + I, Ymm) == UC_ERR_OK) {
            Out.SetYmm256(static_cast<size_t>(I), Ymm);
        } else {
            YmmOk = false;
            uint8_t Xmm[16] = {};
            if (uc_reg_read(Uc, UC_X86_REG_XMM0 + I, Xmm) == UC_ERR_OK) {
                Out.SetXmm128(static_cast<size_t>(I), Xmm);
            }
        }
    }
    Out.HasYmmHigh = YmmOk;
    Out.HasZmmHigh = false;
    return true;
}

bool UnicornBackend::ImportState(const GuestCpuState& State) {
    if (!Uc) return false;
    (void)WriteGprs(State.Gpr);
    uc_reg_write(Uc, UC_X86_REG_RIP, &State.Rip);
    uc_reg_write(Uc, UC_X86_REG_RFLAGS, &State.Rflags);

    uc_reg_write(Uc, UC_X86_REG_CR0, &State.Cr0);
    uc_reg_write(Uc, UC_X86_REG_CR2, &State.Cr2);
    uc_reg_write(Uc, UC_X86_REG_CR3, &State.Cr3);
    uc_reg_write(Uc, UC_X86_REG_CR4, &State.Cr4);
    uc_reg_write(Uc, UC_X86_REG_CR8, &State.Cr8);
    UnicornEmu::SetEngineIrql(Uc, State.Irql);

    static const int kDrIds[8] = {
        UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
        UC_X86_REG_DR4, UC_X86_REG_DR5, UC_X86_REG_DR6, UC_X86_REG_DR7
    };
    for (int I = 0; I < 8; ++I) uc_reg_write(Uc, kDrIds[I], &State.Dr[I]);

    // Write segment selectors BEFORE FS_BASE/GS_BASE so selector loads cannot clobber bases.
    auto WriteSeg = [&](int UcId, const SegmentReg& Seg) {
        uint16_t Sel = Seg.Selector;
        uc_reg_write(Uc, UcId, &Sel);
    };
    WriteSeg(UC_X86_REG_CS, State.Cs);
    WriteSeg(UC_X86_REG_DS, State.Ds);
    WriteSeg(UC_X86_REG_ES, State.Es);
    WriteSeg(UC_X86_REG_FS, State.Fs);
    WriteSeg(UC_X86_REG_GS, State.Gs);
    WriteSeg(UC_X86_REG_SS, State.Ss);
    WriteSeg(UC_X86_REG_TR, State.Tr);
    WriteSeg(UC_X86_REG_LDTR, State.Ldtr);

    uc_reg_write(Uc, UC_X86_REG_FS_BASE, &State.FsBase);
    uc_reg_write(Uc, UC_X86_REG_GS_BASE, &State.GsBase);

    if (State.Gdtr.Base != 0) {
        uc_x86_mmr Gdtr{};
        Gdtr.base = State.Gdtr.Base;
        Gdtr.limit = State.Gdtr.Limit;
        uc_reg_write(Uc, UC_X86_REG_GDTR, &Gdtr);
    }
    if (State.Idtr.Base != 0) {
        uc_x86_mmr Idtr{};
        Idtr.base = State.Idtr.Base;
        Idtr.limit = State.Idtr.Limit;
        uc_reg_write(Uc, UC_X86_REG_IDTR, &Idtr);
    }

    auto SyncMsrBack = [&](uint32_t Id, uint64_t Val, bool SkipIfZero) {
        if (SkipIfZero && Val == 0) return;
        (void)WriteMsr(Uc, Id, Val);
        (void)UnicornEmu::TrySetMsrValue(Uc, Id, Val);
    };
    if (State.Efer != 0) (void)WriteMsr(Uc, 0xC0000080u, State.Efer);
    SyncMsrBack(0xC0000081u, State.Star, true);
    SyncMsrBack(0xC0000082u, State.Lstar, true);
    SyncMsrBack(0xC0000083u, State.Cstar, true);
    SyncMsrBack(0xC0000084u, State.Sfmask, true);
    SyncMsrBack(0xC0000102u, State.KernelGsBase, true);
    SyncMsrBack(0xC0000103u, State.TscAux, false);
    if (State.ApicBase != 0) (void)WriteMsr(Uc, 0x1Bu, State.ApicBase);
    SyncMsrBack(0x277u, State.Pat, true);
    SyncMsrBack(0x174u, State.SysenterCs, false);
    SyncMsrBack(0x175u, State.SysenterEsp, false);
    SyncMsrBack(0x176u, State.SysenterEip, false);

    InsnEmulator::SetEngineXcr0(Uc, State.Xcr0);
    uint32_t Mx = State.MxCsr;
    uc_reg_write(Uc, UC_X86_REG_MXCSR, &Mx);

    for (int I = 0; I < 16; ++I) {
        if (State.HasYmmHigh) {
            uint8_t Ymm[32] = {};
            State.GetYmm256(static_cast<size_t>(I), Ymm);
            if (uc_reg_write(Uc, UC_X86_REG_YMM0 + I, Ymm) == UC_ERR_OK) continue;
        }
        uint8_t Xmm[16] = {};
        State.GetXmm128(static_cast<size_t>(I), Xmm);
        uc_reg_write(Uc, UC_X86_REG_XMM0 + I, Xmm);
    }
    return true;
}

bool ExportUnicornCpuState(uc_engine* Uc, GuestCpuState& Out) {
    UnicornBackend Backend(Uc);
    return Backend.ExportState(Out);
}

bool ImportUnicornCpuState(uc_engine* Uc, const GuestCpuState& State) {
    UnicornBackend Backend(Uc);
    return Backend.ImportState(State);
}

} // namespace KevlarBackend
