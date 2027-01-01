#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/debug/gdb_stub.h"
#include "core/debug/dbg_bugcheck.h"
#include "core/exception/seh_dispatch.h"
#include "core/exec/instruction_emulator.h"
#include "core/exec/timing_spoof.h"
#include "core/diagnostics/diag_center.h"
#include "api/ke/ke_misc.h"
#include "api/nt/nt_memory.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <ctime>

std::atomic<int> TotalInterruptCount{0};
std::atomic<int> InterruptCounts[256]{};

namespace {
bool NotifyGdbUnhandledException(uc_engine* Uc, uint64_t TrapRip, uint8_t SignalNo, bool ResetOldException = false) {
    if (!GdbStub::IsActive())
        return false;
    bool Redirected = false;
    uint64_t NewRip = 0;
    GdbStub::NotifyTrap(Uc, TrapRip, SignalNo, &Redirected, &NewRip);
    if (Redirected && !KevlarGlobal::StopRequested) {
        uc_reg_write(Uc, UC_X86_REG_RIP, &NewRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = NewRip;
        UnicornEmu::GetPendingSehResume().ResetCpuOldException = ResetOldException;
        uc_emu_stop(Uc);
        return true;
    }
    return false;
}
} // namespace

bool UnicornEmu::Hooks::OnMemReadUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    uint64_t PageAddr = Addr & ~0xFFFULL;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    uint32_t OvReadPerms = 0;
    if (GuestPageTables::TryMapCr3OverridePageOnEngine(Uc, PageAddr, OvReadPerms)) {
        return ((OvReadPerms & UC_PROT_READ) == 0) ? OnMemAccessProt(Uc, UC_MEM_READ_PROT, Addr, Size, Value, UserData) : true;
    }

    static std::atomic<uint64_t> UnmappedReadCount{0};
    static std::atomic<uint64_t> SysModRangeReadCount{0};
    uint64_t CurUnmapped = UnmappedReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
    if (Addr >= SYSMOD_BASE_UC && Addr < SYSMOD_BASE_UC + 0x100000000ULL) {
        uint64_t CurSysMod = SysModRangeReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
        if (CurSysMod <= 20) {
            uint64_t Rip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
            uint64_t DrvRva = (Rip >= DRIVER_BASE_UC) ? Rip - DRIVER_BASE_UC : Rip;
            Logger::Log("{YEL}[UNMAPPED READ] sysmod-range addr=0x%llx size=%d caller=drv+0x%llx{RESET}\n", Addr, Size, DrvRva);
        }
    }
    if (CurUnmapped % 50000 == 0) {
        Logger::Log("{CYN}[UNMAPPED READS] total=%llu sysmod_range=%llu{RESET}\n", CurUnmapped, SysModRangeReadCount.load(std::memory_order_relaxed));
    }

    const bool BlockedByGuestPte = GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, PageAddr);
    uint64_t AllocBase = 0;
    void* AllocHost = nullptr;
    uint64_t AllocSize = 0;
    if (!BlockedByGuestPte && UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize)) {
        uint32_t Perms = UnicornMem::GetPageProtection(PageAddr, UC_PROT_ALL);
        void* HostPage = (uint8_t*)AllocHost + (PageAddr - AllocBase);
        uc_err Err = UC_ERR_OK;
        {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            Err = uc_mem_map_ptr(Uc, PageAddr, 0x1000, Perms, HostPage);
        }
        if ((Perms & UC_PROT_READ) == 0) {
            return OnMemAccessProt(Uc, UC_MEM_READ_PROT, Addr, Size, Value, UserData);
        }
        if (Err == UC_ERR_OK) {
            return true;
        }
    }
    if (GuestPageTables::IsSelfRefVa(PageAddr)) {
        if (GuestPageTables::TryMapSelfRefPageOnEngine(Uc, PageAddr)) {
            return true;
        }
    } else if (GuestPageTables::IsPfnDatabaseVa(PageAddr)) {
        if (GuestPageTables::TryMapPfnDatabasePageOnEngine(Uc, PageAddr)) {
            return true;
        }
    } else if (!BlockedByGuestPte) {
        if (void* ProcHostPage = ProcessVmManager::ResolveVaToHostPtr(PageAddr)) {
            uint32_t Perms = UnicornMem::GetPageProtection(PageAddr, UC_PROT_ALL);
            uc_err Err = UC_ERR_OK;
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                Err = uc_mem_map_ptr(Uc, PageAddr, 0x1000, Perms, ProcHostPage);
            }
            if ((Perms & UC_PROT_READ) == 0) {
                return OnMemAccessProt(Uc, UC_MEM_READ_PROT, Addr, Size, Value, UserData);
            }
            if (Err == UC_ERR_OK) {
                return true;
            }
        }
    }

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    if ((PageAddr >= KUSD_BASE_UC && PageAddr < KUSD_BASE_UC + 0x1000) ||
        (PageAddr >= KUSD_USER_BASE_UC && PageAddr < KUSD_USER_BASE_UC + 0x1000)) {
        uint64_t TargetPage = (PageAddr >= KUSD_BASE_UC) ? KUSD_BASE_UC : KUSD_USER_BASE_UC;
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        if (KusdBlock) {
            uc_mem_map_ptr(Uc, TargetPage, 0x1000, UC_PROT_READ, KusdBlock);
        } else {
            uc_mem_map(Uc, TargetPage, 0x1000, UC_PROT_READ);
        }
        Logger::Log("{BLU}READ UNMAPPED: lazily mapped KUSER_SHARED_DATA at {WHT}0x%llx {GRY}(RIP=0x%llx){RESET}\n", Addr, Rip);
        return true;
    }

    if (PageAddr >= HYPERSPACE_BASE_UC && PageAddr < HYPERSPACE_BASE_UC + HYPERSPACE_SIZE_UC && HyperspaceBlock) {
        uint64_t PageOffset = PageAddr - HYPERSPACE_BASE_UC;
        void* HostPage = (uint8_t*)HyperspaceBlock + PageOffset;
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_err Err = uc_mem_map_ptr(Uc, PageAddr, 0x1000, UC_PROT_ALL, HostPage);
        if (Err == UC_ERR_OK) {
            if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled)
                Logger::Log("{BLU}READ UNMAPPED: {WHT}0x%llx {GRY}(RIP=0x%llx) {BLU}-> hyperspace page map{RESET}\n", Addr, Rip);
            return true;
        }
    }

    if (Addr < 0x10000) {
        Logger::Log("{RED}READ UNMAPPED LOW: {WHT}0x%llx {GRY}(size=%d RIP=0x%llx) {RED}possible null deref{RESET}\n", Addr, Size, Rip);
        std::string Disasm = UnicornEmu::DisassembleAt(Uc, Rip);
        Logger::Log("  {GRY}Instruction: %s{RESET}\n", Disasm.c_str());

        uint64_t Rax = 0, Rcx = 0, Rdx = 0, Rbx = 0, Rsi = 0, Rdi = 0, Rsp = 0, Rbp = 0, R8 = 0, R9 = 0, R10 = 0, R11 = 0, R12 = 0, R13 = 0, R14 = 0, R15 = 0;
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        uc_reg_read(Uc, UC_X86_REG_RBX, &Rbx);
        uc_reg_read(Uc, UC_X86_REG_RSI, &Rsi);
        uc_reg_read(Uc, UC_X86_REG_RDI, &Rdi);
        uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
        uc_reg_read(Uc, UC_X86_REG_RBP, &Rbp);
        uc_reg_read(Uc, UC_X86_REG_R8, &R8);
        uc_reg_read(Uc, UC_X86_REG_R9, &R9);
        uc_reg_read(Uc, UC_X86_REG_R10, &R10);
        uc_reg_read(Uc, UC_X86_REG_R11, &R11);
        uc_reg_read(Uc, UC_X86_REG_R12, &R12);
        uc_reg_read(Uc, UC_X86_REG_R13, &R13);
        uc_reg_read(Uc, UC_X86_REG_R14, &R14);
        uc_reg_read(Uc, UC_X86_REG_R15, &R15);
        Logger::Log("{GRY}  RAX=%016llx RCX=%016llx RDX=%016llx RBX=%016llx{RESET}\n", Rax, Rcx, Rdx, Rbx);
        Logger::Log("{GRY}  RSI=%016llx RDI=%016llx RSP=%016llx RBP=%016llx{RESET}\n", Rsi, Rdi, Rsp, Rbp);
        Logger::Log("{GRY}  R8 =%016llx R9 =%016llx R10=%016llx R11=%016llx{RESET}\n", R8, R9, R10, R11);
        Logger::Log("{GRY}  R12=%016llx R13=%016llx R14=%016llx R15=%016llx{RESET}\n", R12, R13, R14, R15);

        Logger::Log("{GRY}  Stack walk:{RESET}\n");
        for (int I = 0; I < 16; I++) {
            uint64_t StackVal = 0;
            uc_mem_read(Uc, Rsp + I * 8, &StackVal, 8);
            const char* Tag = "";
            if (StackVal >= DRIVER_BASE_UC && StackVal < DRIVER_BASE_UC + 0x10000000ULL)
                Tag = " [DRIVER]";
            else if (StackVal >= SYSMOD_BASE_UC && StackVal < SYSMOD_BASE_UC + 0x100000000ULL)
                Tag = " [SYSMOD]";
            else if (StackVal == SENTINEL_RET_ADDR)
                Tag = " [SENTINEL_RET]";
            Logger::Log("{GRY}  [RSP+0x%02x] = {WHT}0x%016llx%s{RESET}\n", I * 8, StackVal, Tag);
        }

        if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Addr, 0ULL)) {
            uint64_t TargetRip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
            uc_emu_stop(Uc);
            Logger::Log("{CYN}READ UNMAPPED LOW: SEH accepted fault 0x%llx -> resume at 0x%llx{RESET}\n", Addr, TargetRip);
            return false;
        }

        Logger::Log("{RED}READ UNMAPPED LOW: no SEH handler for 0x%llx{RESET}\n", Addr);
        if (NotifyGdbUnhandledException(Uc, Rip, 11 /*SIGSEGV*/))
            return false;
        uc_emu_stop(Uc);
        return false;
    }

    if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Addr, 0ULL)) {
        uint64_t TargetRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
        uc_emu_stop(Uc);
        if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled)
            Logger::Log("{CYN}READ UNMAPPED: SEH accepted fault at 0x%llx -> resume at 0x%llx{RESET}\n", Addr, TargetRip);
        return false;
    }

    if (DIAG_IS_ENABLED()) {
        UnmappedReadEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.Rip = Rip;
        Ev.Base.AccessType = ACCESS_READ;
        DiagCenter::Instance().ResolveVaToModule(Rip, Ev.Base.ModuleBase, Ev.Base.ModuleRva, Ev.ModuleName, sizeof(Ev.ModuleName));
        Ev.FaultAddress = Addr;
        Ev.Size = (uint32_t)Size;
        Ev.CandidateBase4k = Addr & ~0xFFFULL;
        Ev.CandidateBase64k = Addr & ~0xFFFFULL;
        Ev.Offset4k = (uint32_t)(Addr & 0xFFF);
        Ev.Offset64k = (uint32_t)(Addr & 0xFFFF);
        Ev.Hint = (DiagProbeType)DiagCenter::Instance().ComputePeProbeHint(Addr);
        Ev.LazyMapped = 0;
        Ev.HasHandler = 0;
        DiagCenter::Instance().ResolveVaToRegionName(Addr, Ev.RegionName, sizeof(Ev.RegionName));
        DIAG_UNMAPPED_READ(Ev);
    }
    Logger::Log("{RED}READ UNMAPPED: unhandled fault at {WHT}0x%llx {GRY}(size=%d RIP=0x%llx) — stopping emulation{RESET}\n",
        Addr, Size, Rip);
    if (NotifyGdbUnhandledException(Uc, Rip, 11 /*SIGSEGV*/))
        return false;
    uc_emu_stop(Uc);
    return false;
}

bool UnicornEmu::Hooks::OnMemAccessProt(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    (void)Size; (void)Value; (void)UserData;
    uint64_t AccessType = 0ULL;
    const char* Kind = "READ_PROT";
    if (Type == UC_MEM_WRITE_PROT) {
        AccessType = 1ULL;
        Kind = "WRITE_PROT";
    } else if (Type == UC_MEM_FETCH_PROT) {
        AccessType = 8ULL;
        Kind = "FETCH_PROT";
    }

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    Logger::Log("{MAG}%s at {WHT}0x%llx {GRY}(RIP=0x%llx) — dispatching STATUS_ACCESS_VIOLATION{RESET}\n", Kind, Addr, Rip);

    if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Addr, AccessType)) {
        uint64_t TargetRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
        uc_emu_stop(Uc);
        Logger::Log("{CYN}%s: SEH accepted fault at 0x%llx -> resume at 0x%llx{RESET}\n", Kind, Addr, TargetRip);
        return false;
    }

    Logger::Log("{RED}%s: unhandled protection fault at 0x%llx (RIP=0x%llx) — stopping emulation{RESET}\n", Kind, Addr, Rip);
    if (NotifyGdbUnhandledException(Uc, Rip, 11 /*SIGSEGV*/))
        return false;
    uc_emu_stop(Uc);
    return false;
}

static void CorrectFaultRip(uc_engine* Uc, uint32_t IntNo) {
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    if (IntNo == 0x00) {
        uint8_t Code[16] = {};
        uc_mem_read(Uc, Rip, Code, 16);

        ZydisDecodedInstruction Instr;
        ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
        if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, 16, &Instr, Operands))) {
            if (Instr.mnemonic == ZYDIS_MNEMONIC_DIV || Instr.mnemonic == ZYDIS_MNEMONIC_IDIV) {
                return;
            }
        }

        for (int Offset = 1; Offset <= 15; Offset++) {
            uint64_t TryAddr = Rip - Offset;
            uint8_t TryCode[16] = {};
            uc_mem_read(Uc, TryAddr, TryCode, 16);

            ZydisDecodedInstruction TryInstr;
            ZydisDecodedOperand TryOps[ZYDIS_MAX_OPERAND_COUNT];
            if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, TryCode, 16, &TryInstr, TryOps))) {
                if ((TryInstr.mnemonic == ZYDIS_MNEMONIC_DIV || TryInstr.mnemonic == ZYDIS_MNEMONIC_IDIV) &&
                    TryAddr + TryInstr.length == Rip) {
                    Logger::Log("{CYN}  RIP corrected: 0x%llx -> 0x%llx (fault semantics for #DE){RESET}\n", Rip, TryAddr);
                    uc_reg_write(Uc, UC_X86_REG_RIP, &TryAddr);
                    return;
                }
            }
        }

        Logger::Log("{YEL}  #DE RIP correction: could not find DIV/IDIV before 0x%llx{RESET}\n", Rip);
    }

    if (IntNo == 0x06) {
        uint8_t Code[16] = {};
        uc_mem_read(Uc, Rip, Code, 16);

        ZydisDecodedInstruction Instr;
        ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, 16, &Instr, Operands))) {
            return;
        }

        if (Instr.mnemonic == ZYDIS_MNEMONIC_UD2 ||
            Instr.mnemonic == ZYDIS_MNEMONIC_UD1 ||
            Instr.mnemonic == ZYDIS_MNEMONIC_UD0) {
            return;
        }
        // Unicorn 2 TCG delivers #UD with fault semantics (RIP already points at the faulting opcode).
        // Do not scan backward into preceding instruction immediates when Rip decodes to a valid instruction.
        return;
    }

    if (IntNo == 0x0D) {
        return; // #GP is a fault; Unicorn TCG PC is already at the faulting instruction
    }
}

namespace {
void ResumeAfterSehDispatch(uc_engine* Uc, bool ResetOldException = false) {
    uint64_t TargetRip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
    UnicornEmu::GetPendingSehResume().Active = true;
    UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
    UnicornEmu::GetPendingSehResume().ResetCpuOldException = ResetOldException;
    uc_emu_stop(Uc);
}

} // namespace

void UnicornEmu::ClassifyGpException(uc_engine* Uc, uint64_t Rip, uint32_t& OutCode, uint64_t& OutFaultAddr, uint64_t& OutAccessType) {
    OutCode = STATUS_ACCESS_VIOLATION_EX;
    OutFaultAddr = 0xFFFFFFFFFFFFFFFFULL;
    OutAccessType = 0ULL;

    uint8_t Code[16] = {};
    if (uc_mem_read(Uc, Rip, Code, sizeof(Code)) != UC_ERR_OK)
        return;

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, sizeof(Code), &Instr, Ops)))
        return;

    switch (Instr.mnemonic) {
    case ZYDIS_MNEMONIC_CLI:
    case ZYDIS_MNEMONIC_STI:
    case ZYDIS_MNEMONIC_HLT:
    case ZYDIS_MNEMONIC_IN:
    case ZYDIS_MNEMONIC_OUT:
    case ZYDIS_MNEMONIC_INSB:
    case ZYDIS_MNEMONIC_INSW:
    case ZYDIS_MNEMONIC_INSD:
    case ZYDIS_MNEMONIC_OUTSB:
    case ZYDIS_MNEMONIC_OUTSW:
    case ZYDIS_MNEMONIC_OUTSD:
    case ZYDIS_MNEMONIC_RDMSR:
    case ZYDIS_MNEMONIC_WRMSR:
    case ZYDIS_MNEMONIC_RDPMC:
    case ZYDIS_MNEMONIC_CLTS:
    case ZYDIS_MNEMONIC_INVD:
    case ZYDIS_MNEMONIC_WBINVD:
    case ZYDIS_MNEMONIC_INVPCID:
    case ZYDIS_MNEMONIC_LMSW:
    case ZYDIS_MNEMONIC_LGDT:
    case ZYDIS_MNEMONIC_LIDT:
    case ZYDIS_MNEMONIC_LLDT:
    case ZYDIS_MNEMONIC_LTR:
    case ZYDIS_MNEMONIC_SWAPGS:
    case ZYDIS_MNEMONIC_XSETBV:
    case ZYDIS_MNEMONIC_VMCALL:
    case ZYDIS_MNEMONIC_VMLAUNCH:
    case ZYDIS_MNEMONIC_VMRESUME:
    case ZYDIS_MNEMONIC_VMXOFF:
    case ZYDIS_MNEMONIC_VMXON:
    case ZYDIS_MNEMONIC_VMCLEAR:
    case ZYDIS_MNEMONIC_VMPTRLD:
    case ZYDIS_MNEMONIC_VMPTRST:
    case ZYDIS_MNEMONIC_VMREAD:
    case ZYDIS_MNEMONIC_VMWRITE:
        OutCode = STATUS_PRIVILEGED_INSTRUCTION;
        OutFaultAddr = 0;
        return;
    case ZYDIS_MNEMONIC_MOV:
        for (int I = 0; I < Instr.operand_count_visible; ++I) {
            if (Ops[I].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                ((Ops[I].reg.value >= ZYDIS_REGISTER_CR0 && Ops[I].reg.value <= ZYDIS_REGISTER_CR15) ||
                 (Ops[I].reg.value >= ZYDIS_REGISTER_DR0 && Ops[I].reg.value <= ZYDIS_REGISTER_DR15))) {
                OutCode = STATUS_PRIVILEGED_INSTRUCTION;
                OutFaultAddr = 0;
                return;
            }
        }
        break;
    default:
        break;
    }

    for (int I = 0; I < Instr.operand_count_visible; ++I) {
        if (Ops[I].type == ZYDIS_OPERAND_TYPE_MEMORY && (Ops[I].actions & ZYDIS_OPERAND_ACTION_MASK_WRITE)) {
            OutAccessType = 1ULL;
            break;
        }
    }
}

void UnicornEmu::Hooks::OnInterrupt(uc_engine* Uc, uint32_t IntNo, void* UserData) {
    (void)UserData;
    TotalInterruptCount.fetch_add(1, std::memory_order_relaxed);
    if (IntNo < 256) InterruptCounts[IntNo].fetch_add(1, std::memory_order_relaxed);

    if (IntNo == 0x20) {
        static std::atomic<int> Int20LogCount{0};
        const int HitNo = Int20LogCount.fetch_add(1, std::memory_order_relaxed) + 1;
        if (HitNo <= 8) {
            uint64_t Rip = 0, Rax = 0, Rcx = 0, Rdx = 0, Rsp = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
            uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
            uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
            uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
            uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
            if (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) {
                Logger::Log("{YEL}[INT 0x20] #%d RIP=0x%llx (drv+0x%llx) RAX=0x%llx RCX=0x%llx RDX=0x%llx RSP=0x%llx{RESET}\n",
                    HitNo, Rip, Rip - DRIVER_BASE_UC, Rax, Rcx, Rdx, Rsp);
            } else {
                Logger::Log("{YEL}[INT 0x20] #%d RIP=0x%llx RAX=0x%llx RCX=0x%llx RDX=0x%llx RSP=0x%llx{RESET}\n",
                    HitNo, Rip, Rax, Rcx, Rdx, Rsp);
            }
        }
        return;
    }

    if (IntNo == 3) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

        if (SehDispatch::IsPendingFilterDispatch() &&
            Rip >= EXCEPTION_TRAMPOLINE_UC && Rip <= EXCEPTION_TRAMPOLINE_UC + 4) {
            if (SehDispatch::CompleteFilterDispatch(Uc)) {
                ResumeAfterSehDispatch(Uc);
                return;
            }
            Logger::Log("{RED}Filter dispatch failed - stopping{RESET}\n");
            uc_emu_stop(Uc);
            return;
        }

        uint64_t FaultRip = (Rip >= 1) ? (Rip - 1) : Rip;
        uint8_t OpBytes[2] = {};
        if (Rip >= 2 && uc_mem_read(Uc, Rip - 2, OpBytes, 2) == UC_ERR_OK && OpBytes[0] == 0xCD && OpBytes[1] == 0x03) {
            FaultRip = Rip - 2;
        }
        uc_reg_write(Uc, UC_X86_REG_RIP, &FaultRip);

        static int Int3DispatchCount = 0;
        Int3DispatchCount++;
        if (Int3DispatchCount <= 20 || (Int3DispatchCount % 100000) == 0) {
            Logger::Log("{MAG}[INT 3] #%d breakpoint at RIP=0x%llx - SEH dispatch{RESET}\n", Int3DispatchCount, FaultRip);
        }

        if (SehDispatch::DispatchException(Uc, STATUS_BREAKPOINT_EX)) {
            ResumeAfterSehDispatch(Uc);
            return;
        }

        if (GdbStub::IsActive()) {
            bool Redirected = false;
            bool RipExplicitlyWritten = false;
            uint64_t NewRip = 0;
            GdbStub::NotifyTrap(Uc, FaultRip, 5 /*SIGTRAP*/, &Redirected, &NewRip, false, &RipExplicitlyWritten);
            if (KevlarGlobal::StopRequested) {
                uc_emu_stop(Uc);
                return;
            }
            uint64_t ResumeRip = (Redirected || RipExplicitlyWritten) ? NewRip : Rip;
            uc_reg_write(Uc, UC_X86_REG_RIP, &ResumeRip);
            ResumeAfterSehDispatch(Uc);
            return;
        }

        uc_reg_write(Uc, UC_X86_REG_RIP, &Rip);
        if (Int3DispatchCount <= 20) {
            Logger::Log("{YEL}INT3 unhandled at 0x%llx - skipping{RESET}\n", FaultRip);
        }
        return;
    }

    if (IntNo == 1) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        uint8_t PrevByte = 0;
        if (Rip >= 1 && uc_mem_read(Uc, Rip - 1, &PrevByte, 1) == UC_ERR_OK && PrevByte == 0xF1) {
            uint64_t FaultRip = Rip - 1;
            uc_reg_write(Uc, UC_X86_REG_RIP, &FaultRip);
            Rip = FaultRip;
        }

        static int Int1Count = 0;
        Int1Count++;
        if (Int1Count <= 20) {
            Logger::Log("{MAG}[INT 1] #%d single-step trap at RIP=0x%llx{RESET}\n", Int1Count, Rip);
        }

        uint64_t Rflags = 0;
        uc_reg_read(Uc, UC_X86_REG_RFLAGS, &Rflags);
        Rflags &= ~0x100ULL;
        uc_reg_write(Uc, UC_X86_REG_RFLAGS, &Rflags);

        if (SehDispatch::DispatchException(Uc, STATUS_SINGLE_STEP_EX)) {
            ResumeAfterSehDispatch(Uc);
            return;
        }

        (void)NotifyGdbUnhandledException(Uc, Rip, 5 /*SIGTRAP*/);
        return;
    }

    if (IntNo == 0x29) {
        uint64_t Rcx = 0, Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        uint64_t FaultRip = (Rip >= 2) ? (Rip - 2) : Rip;
        uint8_t OpBytes[2] = {};
        if (Rip >= 2 && uc_mem_read(Uc, Rip - 2, OpBytes, 2) == UC_ERR_OK && OpBytes[0] == 0xCD && OpBytes[1] == 0x29) {
            uc_reg_write(Uc, UC_X86_REG_RIP, &FaultRip);
        }
        Logger::Log("{RED}__fastfail (INT 29h) code=0x%llx RIP=0x%llx — halting kernel execution{RESET}\n", Rcx, FaultRip);
        if (NotifyGdbUnhandledException(Uc, FaultRip, 5 /*SIGTRAP*/))
            return;
        if (Uc == UnicornEmu::PrimaryEngine) {
            KevlarGlobal::StopRequested = true;
            KevlarGlobal::SetStopReason("fastfail");
        }
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 0x2C) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        uint64_t FaultRip = Rip;
        uint8_t OpBytes[2] = {};
        if (Rip >= 2 && uc_mem_read(Uc, Rip - 2, OpBytes, 2) == UC_ERR_OK && OpBytes[0] == 0xCD && OpBytes[1] == 0x2C) {
            FaultRip = Rip - 2;
            uc_reg_write(Uc, UC_X86_REG_RIP, &FaultRip);
        }
        Logger::Log("{MAG}Assertion (INT 2Ch) at RIP=0x%llx - attempting SEH dispatch{RESET}\n", FaultRip);
        if (SehDispatch::DispatchException(Uc, STATUS_ASSERTION_FAILURE)) {
            ResumeAfterSehDispatch(Uc);
            return;
        }
        Logger::Log("{RED}INT 2Ch unhandled - stopping{RESET}\n");
        if (NotifyGdbUnhandledException(Uc, FaultRip, 5 /*SIGTRAP*/))
            return;
        if (Uc == UnicornEmu::PrimaryEngine) {
            KevlarGlobal::StopRequested = true;
            KevlarGlobal::SetStopReason("unhandled_int2c");
        }
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 0x05) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        uint64_t NextRip = Rip;
        uint64_t FaultRip = Rip;
        uint8_t OpBytes[2] = {};
        if (Rip >= 2 && uc_mem_read(Uc, Rip - 2, OpBytes, 2) == UC_ERR_OK && OpBytes[0] == 0xCD && OpBytes[1] == 0x05) {
            FaultRip = Rip - 2;
        }
        uint32_t BoundAction = KeDispatchBoundCallbacks();
        if (BoundAction == 1u /*BoundExceptionHandled*/) {
            uc_reg_write(Uc, UC_X86_REG_RIP, &NextRip);
            ResumeAfterSehDispatch(Uc, true);
            return;
        }
        uc_reg_write(Uc, UC_X86_REG_RIP, &FaultRip);
        if (BoundAction == 2u /*BoundExceptionError*/) {
            Logger::Log("{RED}INT 5 BoundExceptionError at RIP=0x%llx -> bugcheck 0x138{RESET}\n", FaultRip);
            if (NotifyGdbUnhandledException(Uc, FaultRip, 5 /*SIGTRAP*/, true))
                return;
            h_KeBugCheckEx(0x138u /*BOUND_EXCEPTION_UNHANDLED*/, FaultRip, 0, 0, 0);
            uc_emu_stop(Uc);
            return;
        }
        Logger::Log("{MAG}BOUND Range Exceeded (INT 5) at RIP=0x%llx (cb=%u) - attempting SEH dispatch{RESET}\n",
            FaultRip, BoundAction);
        if (SehDispatch::DispatchException(Uc, 0xC000008Cu /*STATUS_ARRAY_BOUNDS_EXCEEDED*/)) {
            ResumeAfterSehDispatch(Uc, true);
            return;
        }
        Logger::Log("{RED}INT 5 unhandled - stopping{RESET}\n");
        if (NotifyGdbUnhandledException(Uc, FaultRip, 5 /*SIGTRAP*/, true))
            return;
        if (Uc == UnicornEmu::PrimaryEngine) {
            KevlarGlobal::StopRequested = true;
            KevlarGlobal::SetStopReason("unhandled_int5");
        }
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 0x00) {
        CorrectFaultRip(Uc, IntNo);
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        Logger::Log("{MAG}Divide by zero (INT 0) at RIP=0x%llx - attempting SEH dispatch{RESET}\n", Rip);
        if (SehDispatch::DispatchException(Uc, STATUS_INTEGER_DIVIDE_BY_ZERO)) {
            ResumeAfterSehDispatch(Uc, true);
            return;
        }
        Logger::Log("{RED}Divide by zero unhandled at RIP=0x%llx — stopping emulation{RESET}\n", Rip);
        if (NotifyGdbUnhandledException(Uc, Rip, 8 /*SIGFPE*/, true))
            return;
        if (Uc == UnicornEmu::PrimaryEngine) {
            KevlarGlobal::StopRequested = true;
            KevlarGlobal::SetStopReason("unhandled_divide_by_zero");
        }
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 6) {
        CorrectFaultRip(Uc, IntNo);
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        InsnEmulator::GetPendingInsnFault() = {};
        if (InsnEmulator::TryEmulate(Uc, Rip)) {
            ResumeAfterSehDispatch(Uc);
            return;
        }
        auto& InsnFault = InsnEmulator::GetPendingInsnFault();
        if (InsnFault.Active) {
            uint32_t Code = InsnFault.ExceptionCode;
            uint64_t FaultAddr = InsnFault.FaultAddress;
            uint64_t AccType = InsnFault.AccessType;
            InsnFault = {};
            if (SehDispatch::DispatchException(Uc, Code, FaultAddr, AccType)) {
                ResumeAfterSehDispatch(Uc);
                return;
            }
            Logger::Log("{RED}Emulated instruction fault 0x%08x unhandled at RIP=0x%llx - stopping{RESET}\n", Code, Rip);
            uint8_t Sig = (Code == STATUS_ILLEGAL_INSTRUCTION_EX || Code == STATUS_PRIVILEGED_INSTRUCTION) ? 4u : 11u;
            if (NotifyGdbUnhandledException(Uc, Rip, Sig))
                return;
            uc_emu_stop(Uc);
            return;
        }
        Logger::Log("{MAG}Invalid opcode (INT 6) at RIP=0x%llx - attempting SEH dispatch{RESET}\n", Rip);
        std::string Disasm = UnicornEmu::DisassembleAt(Uc, Rip);
        Logger::Log("{GRY}Instruction: %s{RESET}\n", Disasm.c_str());
        if (SehDispatch::DispatchException(Uc, STATUS_ILLEGAL_INSTRUCTION_EX)) {
            ResumeAfterSehDispatch(Uc);
            return;
        }
        Logger::Log("{RED}Invalid opcode unhandled - stopping{RESET}\n");
        if (NotifyGdbUnhandledException(Uc, Rip, 4 /*SIGILL*/))
            return;
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 0xD || IntNo == 0x8) {
        CorrectFaultRip(Uc, 0xD);
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        InsnEmulator::GetPendingInsnFault() = {};
        if (InsnEmulator::TryEmulate(Uc, Rip)) {
            ResumeAfterSehDispatch(Uc, true);
            return;
        }
        auto& InsnFault = InsnEmulator::GetPendingInsnFault();
        if (InsnFault.Active) {
            uint32_t Code = InsnFault.ExceptionCode;
            uint64_t FaultAddr = InsnFault.FaultAddress;
            uint64_t AccType = InsnFault.AccessType;
            InsnFault = {};
            if (SehDispatch::DispatchException(Uc, Code, FaultAddr, AccType)) {
                ResumeAfterSehDispatch(Uc, true);
                return;
            }
            Logger::Log("{RED}GPF emulated instruction fault 0x%08x unhandled at RIP=0x%llx - stopping{RESET}\n", Code, Rip);
            uint8_t Sig = (Code == STATUS_ILLEGAL_INSTRUCTION_EX || Code == STATUS_PRIVILEGED_INSTRUCTION) ? 4u : 11u;
            if (NotifyGdbUnhandledException(Uc, Rip, Sig, true))
                return;
            uc_emu_stop(Uc);
            return;
        }
        uint32_t GpCode = STATUS_ACCESS_VIOLATION_EX;
        uint64_t GpFaultAddr = 0xFFFFFFFFFFFFFFFFULL;
        uint64_t GpAccessType = 0ULL;
        UnicornEmu::ClassifyGpException(Uc, Rip, GpCode, GpFaultAddr, GpAccessType);
        Logger::Log("{MAG}GPF (INT 0x%x) at RIP=0x%llx -> code=0x%08x - attempting SEH dispatch{RESET}\n", IntNo, Rip, GpCode);
        if (SehDispatch::DispatchException(Uc, GpCode, GpFaultAddr, GpAccessType)) {
            ResumeAfterSehDispatch(Uc, true);
            return;
        }
        Logger::Log("{RED}GPF unhandled - stopping{RESET}\n");
        if (NotifyGdbUnhandledException(Uc, Rip, 11 /*SIGSEGV*/, true))
            return;
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 0xE) {
        uint64_t Rip = 0;
        uint64_t Cr2 = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        uc_reg_read(Uc, UC_X86_REG_CR2, &Cr2);
        Logger::Log("{MAG}Page fault (INT 0Eh) at RIP=0x%llx CR2=0x%llx - attempting SEH dispatch{RESET}\n", Rip, Cr2);
        if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Cr2, 0ULL)) {
            ResumeAfterSehDispatch(Uc, true);
            return;
        }
        Logger::Log("{RED}Page fault unhandled - stopping{RESET}\n");
        if (NotifyGdbUnhandledException(Uc, Rip, 11 /*SIGSEGV*/, true))
            return;
        uc_emu_stop(Uc);
        return;
    }

    if (IntNo == 0x11) {
        CorrectFaultRip(Uc, IntNo);
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        Logger::Log("{MAG}Alignment check (INT 11h) at RIP=0x%llx - attempting SEH dispatch{RESET}\n", Rip);
        if (SehDispatch::DispatchException(Uc, STATUS_DATATYPE_MISALIGNMENT)) {
            ResumeAfterSehDispatch(Uc);
            return;
        }
        Logger::Log("{RED}Alignment check unhandled - stopping{RESET}\n");
        if (NotifyGdbUnhandledException(Uc, Rip, 7 /*SIGBUS*/))
            return;
        uc_emu_stop(Uc);
        return;
    }

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    Logger::Log("{MAG}Interrupt 0x%x at RIP=0x%llx - attempting SEH dispatch{RESET}\n", IntNo, Rip);
    uint32_t ExCode = SehDispatch::IntNoToExceptionCode(IntNo);
    if (SehDispatch::DispatchException(Uc, ExCode)) {
        ResumeAfterSehDispatch(Uc);
        return;
    }
    Logger::Log("{RED}Unhandled interrupt: 0x%x at RIP=0x%llx - stopping{RESET}\n", IntNo, Rip);
    if (NotifyGdbUnhandledException(Uc, Rip, 5 /*SIGTRAP*/))
        return;
    uc_emu_stop(Uc);
}

void UnicornEmu::Hooks::OnSyscall(uc_engine* Uc, void* UserData) {
    uint64_t Rax = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    Logger::Log("{YEL}SYSCALL #%llu at RIP=0x%llx - returning STATUS_NOT_SUPPORTED{RESET}\n", Rax, Rip);

    Rax = 0xC00000BB;
    uc_reg_write(Uc, UC_X86_REG_RAX, &Rax);

    uint64_t R11 = 0;
    uc_reg_read(Uc, UC_X86_REG_RFLAGS, &R11);
    uc_reg_write(Uc, UC_X86_REG_R11, &R11);

    uint64_t Rcx = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rcx);
    Rcx += 2;
    uc_reg_write(Uc, UC_X86_REG_RCX, &Rcx);
}
