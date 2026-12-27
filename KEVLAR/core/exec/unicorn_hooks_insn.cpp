#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include "core/exception/seh_dispatch.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <intrin.h>

void UnicornEmu::Hooks::OnRdtsc(uc_engine* Uc, void* UserData) {
    const bool IsRdtscp = (UserData != nullptr);
    LARGE_INTEGER CurrentQpc;
    QueryPerformanceCounter(&CurrentQpc);

    static std::atomic<uint64_t> RdtscCallCount{ 0 };
    uint64_t CallNo = ++RdtscCallCount;
    if (CallNo <= 5 || CallNo % 100000 == 0) {
        uint64_t Rip2 = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip2);
        uint64_t DrvRva = (Rip2 >= DRIVER_BASE_UC) ? Rip2 - DRIVER_BASE_UC : Rip2;
        Logger::Log("{MAG}[%s #%llu] drv+0x%llx{RESET}\n", IsRdtscp ? "RDTSCP" : "RDTSC", CallNo, DrvRva);
    }

    uint64_t Rip = 0;
    if (DiagnosticHooksEnabled)
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    uint64_t BaseTsc = GetVirtualTscBase();

    uint64_t EmulatedTsc = BaseTsc;
    bool UseTimingModel = false;
    double TmCpuidMean = 100.0;
    double TmCpuidStd = 15.0;
    double TmRdtscMean = 35.0;
    double TmRdtscStd = 15.0;
    if (!KevlarGlobal::TimingModelJsonPath.empty()) {
        const auto Tm = KevlarTelemetry::GetTimingModelSnapshot();
        if (Tm.Loaded) {
            UseTimingModel = true;
            TmCpuidMean = (Tm.CpuidCyclesMean >= 10.0) ? Tm.CpuidCyclesMean : 100.0;
            TmCpuidStd = (Tm.CpuidCyclesStd > 0.0) ? Tm.CpuidCyclesStd : 10.0;
            TmRdtscMean = (Tm.RdtscDeltaMean >= 10.0) ? Tm.RdtscDeltaMean : 35.0;
            TmRdtscStd = (Tm.RdtscDeltaStd > 0.0) ? Tm.RdtscDeltaStd : 15.0;
        }
    }

    static thread_local int64_t TlsLastSeenHostPauseQpc = 0;
    const int64_t CurPauseQpc = GetTotalHostPauseQpcTicks();
    int64_t PauseDelta = (TlsLastRdtscQpc > 0 && CurPauseQpc > TlsLastSeenHostPauseQpc)
        ? (CurPauseQpc - TlsLastSeenHostPauseQpc)
        : 0;
    TlsLastSeenHostPauseQpc = CurPauseQpc;

    int64_t DeltaQpc = (TlsLastRdtscQpc > 0) ? (CurrentQpc.QuadPart - TlsLastRdtscQpc - PauseDelta) : 0;
    if (DeltaQpc < 0) DeltaQpc = 0;
    double DeltaSeconds = (UnicornEmu::QpcFrequency > 0 && TlsLastRdtscQpc > 0)
        ? ((double)DeltaQpc / (double)UnicornEmu::QpcFrequency)
        : 1.0;
    // If virtual time jumped significantly (e.g., KeDelayExecutionThread / KeWait*), resync to BaseTsc.
    const bool VirtualSleepAdvanced = (TlsLastRdtscValue > 0 && BaseTsc > TlsLastRdtscValue + 500000ULL);

    if (TlsCpuidBetweenRdtsc && TlsLastRdtscValue > 0 && !VirtualSleepAdvanced && DeltaSeconds < 0.050) {
        int64_t CpuidCost = UseTimingModel
            ? ((int64_t)TmCpuidMean + TscGaussianJitter(TmCpuidStd))
            : (int64_t)(50 + (TscFastRand() % 201));
        if (CpuidCost < 10) CpuidCost = 10;
        EmulatedTsc = TlsLastRdtscValue + (uint64_t)CpuidCost;
        TlsCpuidBetweenRdtsc = false;
        TlsShortIntervalCount = 0;
    } else if (TlsLastRdtscQpc > 0 && !VirtualSleepAdvanced) {
        TlsCpuidBetweenRdtsc = false;
        if (DeltaSeconds < ShortIntervalThreshold) {
            TlsShortIntervalCount++;
            if (TlsShortIntervalCount > BusyWaitThreshold) {
                uint64_t JumpTicks;
                if (TlsShortIntervalCount > 5000) {
                    JumpTicks = 300000 + (TscFastRand() % 100000);
                } else if (TlsShortIntervalCount > 1000) {
                    JumpTicks = 100000 + (TscFastRand() % 50000);
                } else if (TlsShortIntervalCount > 200) {
                    JumpTicks = 30000 + (TscFastRand() % 10000);
                } else {
                    JumpTicks = 5000 + (TscFastRand() % 3000);
                }
                EmulatedTsc = TlsLastRdtscValue + JumpTicks;
                uint64_t TscHz = GetVirtualTscHz();
                if (TscHz > 0) {
                    int64_t Jump100Ns = (int64_t)((JumpTicks * 10000000ULL) / TscHz);
                    if (Jump100Ns > 0) {
                        AdvanceVirtualSleep100Ns(Jump100Ns);
                        UnicornEmu::UpdateKusdTimeValues();
                    }
                }
            } else if (UseTimingModel) {
                int64_t Step = (int64_t)TmRdtscMean + TscGaussianJitter(TmRdtscStd);
                if (Step < 12) Step = 12;
                EmulatedTsc = TlsLastRdtscValue + (uint64_t)Step;
            } else {
                double RawDelta = (double)DeltaQpc * UnicornEmu::TscPerQpcTick;
                double ScaledDelta = RawDelta / GetEffectiveEmulationSpeedRatio();
                double Variance = 1.0 + (double)(TscFastRand() % 100) / 500.0;
                ScaledDelta *= Variance;
                if (ScaledDelta < 20.0) ScaledDelta = 20.0;
                if (ScaledDelta > 5000.0) ScaledDelta = 5000.0;
                EmulatedTsc = TlsLastRdtscValue + (uint64_t)ScaledDelta;
                int64_t Jitter = TscGaussianJitter(15.0);
                int64_t JitteredTsc = (int64_t)EmulatedTsc + Jitter;
                if (JitteredTsc > (int64_t)TlsLastRdtscValue) {
                    EmulatedTsc = (uint64_t)JitteredTsc;
                }
            }
        } else {
            TlsShortIntervalCount = 0;
            EmulatedTsc = BaseTsc;
        }
    } else {
        TlsCpuidBetweenRdtsc = false;
        TlsShortIntervalCount = 0;
        EmulatedTsc = BaseTsc;
        int64_t Jitter = TscGaussianJitter(UseTimingModel ? TmRdtscStd : 15.0);
        int64_t JitteredTsc = (int64_t)EmulatedTsc + Jitter;
        if (JitteredTsc > (int64_t)TlsLastRdtscValue) {
            EmulatedTsc = (uint64_t)JitteredTsc;
        }
    }

    if (EmulatedTsc < BaseTsc && TlsShortIntervalCount <= BusyWaitThreshold && !UseTimingModel) {
        EmulatedTsc = BaseTsc;
    }
    if (EmulatedTsc <= TlsLastRdtscValue) {
        EmulatedTsc = TlsLastRdtscValue + 10 + (TscFastRand() % 15);
    }
    EmulatedTsc = CommitMonotonicTsc(EmulatedTsc);

    TlsLastRdtscValue = EmulatedTsc;

    if (DiagnosticHooksEnabled) {
        static int RdtscLogCount = 0;
        RdtscLogCount++;
        uint64_t DriverRva = Rip - DRIVER_BASE_UC;
        if (RdtscLogCount <= 30 || (RdtscLogCount % 1000 == 0)) {
            Logger::Log("{YEL}[%s #%d] @ RIP=0x%llx (drv+0x%llx) TSC=0x%llx base=0x%llx shortStreak=%d{RESET}\n",
                IsRdtscp ? "RDTSCP" : "RDTSC", RdtscLogCount, Rip, DriverRva, EmulatedTsc, BaseTsc, TlsShortIntervalCount);
        }
    }

    uint64_t Eax = EmulatedTsc & 0xFFFFFFFFULL;
    uint64_t Edx = (EmulatedTsc >> 32) & 0xFFFFFFFFULL;

    uc_reg_write(Uc, UC_X86_REG_RAX, &Eax);
    uc_reg_write(Uc, UC_X86_REG_RDX, &Edx);

    if (IsRdtscp) {
        uint64_t TscAux = UnicornEmu::GetMsrValue(Uc, 0xC0000103) & 0xFFFFFFFFULL;
        uc_reg_write(Uc, UC_X86_REG_RCX, &TscAux);
    }

    static std::atomic<uint64_t> LastKusdUpdateTsc{ 0 };
    uint64_t PrevUpdate = LastKusdUpdateTsc.load(std::memory_order_relaxed);
    if (EmulatedTsc > PrevUpdate + 10000ULL) {
        LastKusdUpdateTsc.store(EmulatedTsc, std::memory_order_relaxed);
        UpdateKusdTimeValues();
    }

    LARGE_INTEGER ExitQpc;
    QueryPerformanceCounter(&ExitQpc);
    TlsLastRdtscQpc = ExitQpc.QuadPart;
    const int64_t HookPauseDelta = GetTotalHostPauseQpcTicks() - CurPauseQpc;
    const int64_t NetHookTicks = (ExitQpc.QuadPart - CurrentQpc.QuadPart) - (HookPauseDelta > 0 ? HookPauseDelta : 0);
    if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
        InterlockedAdd64(&UnicornEmu::HookTimeAccumulated, NetHookTicks);
    }
}

static int TraceInstrCount = 0;
static const int TraceInstrMax = 100000;
static int TraceLogCount = 0;
static const int TraceLogMax = 2000;

void UnicornEmu::Hooks::OnDriverTrace(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    TraceInstrCount++;

    if (TraceLogCount >= TraceLogMax)
        return;

    bool IsCall = false;
    bool IsRet = false;
    uint8_t Buf[15] = { 0 };
    uc_mem_read(Uc, Addr, Buf, 15);

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    ZyanStatus Status = ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Buf, 15, &Instr, Operands);
    if (ZYAN_SUCCESS(Status)) {
        IsCall = (Instr.mnemonic == ZYDIS_MNEMONIC_CALL);
        IsRet = (Instr.mnemonic == ZYDIS_MNEMONIC_RET);
    }

    if (TraceInstrCount <= 20) {
        std::string Disasm = UnicornEmu::DisassembleAt(Uc, Addr);
        uint64_t Rax = 0, Rcx = 0, Rdx = 0, Rsp = 0;
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
        Logger::Log("{GRY}[TRACE %d] 0x%llx: %s  | RAX=%llx RCX=%llx RDX=%llx RSP=%llx{RESET}\n",
            TraceInstrCount, Addr, Disasm.c_str(), Rax, Rcx, Rdx, Rsp);
        TraceLogCount++;
        return;
    }

    if (IsCall) {
        std::string Disasm = UnicornEmu::DisassembleAt(Uc, Addr);
        uint64_t Rcx = 0, Rdx = 0, R8 = 0, R9 = 0;
        uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
        uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
        uc_reg_read(Uc, UC_X86_REG_R8, &R8);
        uc_reg_read(Uc, UC_X86_REG_R9, &R9);
        Logger::Log("{GRY}[TRACE CALL #%d] 0x%llx: %s | RCX=%llx RDX=%llx R8=%llx R9=%llx{RESET}\n",
            TraceInstrCount, Addr, Disasm.c_str(), Rcx, Rdx, R8, R9);
        TraceLogCount++;
        return;
    }

    if (IsRet && TraceInstrCount > 100) {
        uint64_t Rsp = 0, Rax = 0;
        uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);

        uint64_t RetTarget = 0;
        uc_mem_read(Uc, Rsp, &RetTarget, 8);

        if (RetTarget < DRIVER_BASE_UC || RetTarget >= DRIVER_BASE_UC + 0x10000000ULL) {
            Logger::Log("{GRY}[TRACE RET #%d] 0x%llx: ret -> 0x%llx | RAX=%llx{RESET}\n",
                TraceInstrCount, Addr, RetTarget, Rax);
            TraceLogCount++;
        }
    }

    if (TraceInstrCount % 10000 == 0) {
        uint64_t Rax = 0;
        uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
        std::string Disasm = UnicornEmu::DisassembleAt(Uc, Addr);
        Logger::Log("{GRY}[TRACE TICK %d] 0x%llx: %s | RAX=%llx{RESET}\n",
            TraceInstrCount, Addr, Disasm.c_str(), Rax);
        TraceLogCount++;
    }
}

void UnicornEmu::InstallDriverTrace(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize) {
    TraceInstrCount = 0;
    uc_hook Hh;
    uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)Hooks::OnDriverTrace, nullptr,
        DriverBase, DriverBase + DriverSize - 1);
    Logger::Log("{CYN}Driver trace installed: 0x%llx - 0x%llx (max %d instructions){RESET}\n",
        DriverBase, DriverBase + DriverSize - 1, TraceInstrMax);
}

static bool RaxErrorCaught = false;
static uint64_t LastRaxErrorRip = 0;
static uint64_t LastRaxErrorInsn = 0;
static int RaxErrorStreak = 0;
void OnRipRingTrace(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    uint64_t Rax = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
    int CurRingIdx = RipRingIdx.fetch_add(1, std::memory_order_relaxed);
    auto& E = RipRingBuf[CurRingIdx % RIP_RING_SIZE];
    E.Rip = Addr;
    E.Rax = Rax;

    if (Rax == 0xC0000022) {
        if (RaxErrorStreak == 0)
            LastRaxErrorRip = Addr;
        RaxErrorStreak++;
        if (RaxErrorStreak == 5 && !RaxErrorCaught) {
            RaxErrorCaught = true;
            uint64_t DriverRva = LastRaxErrorRip - DRIVER_BASE_UC;
            Logger::Log("{RED}[ERROR PERSIST] RAX=0xC0000022 persisted at RIP=0x%llx (drv+0x%llx) insn#%llu{RESET}\n",
                LastRaxErrorRip, DriverRva, RipRingTotal.load(std::memory_order_relaxed) - 4);
            uint32_t Start = (CurRingIdx > 80) ? (uint32_t)(CurRingIdx - 80) : 0;
            for (uint32_t I = Start; I <= (uint32_t)CurRingIdx; I++) {
                auto& Prev = RipRingBuf[I % RIP_RING_SIZE];
                uint64_t PrevRva = Prev.Rip - DRIVER_BASE_UC;
                Logger::Log("  [%llu] drv+0x%llx RAX=0x%llx\n", (uint64_t)I, PrevRva, Prev.Rax);
            }
            uint64_t Rcx = 0, Rdx = 0, R8 = 0, R9 = 0, Rsp = 0, Rbx = 0, Rdi = 0, Rsi = 0;
            uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
            uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
            uc_reg_read(Uc, UC_X86_REG_R8, &R8);
            uc_reg_read(Uc, UC_X86_REG_R9, &R9);
            uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
            uc_reg_read(Uc, UC_X86_REG_RBX, &Rbx);
            uc_reg_read(Uc, UC_X86_REG_RDI, &Rdi);
            uc_reg_read(Uc, UC_X86_REG_RSI, &Rsi);
            Logger::Log("{RED}  Regs: RCX=0x%llx RDX=0x%llx R8=0x%llx R9=0x%llx RSP=0x%llx RBX=0x%llx RDI=0x%llx RSI=0x%llx{RESET}\n",
                Rcx, Rdx, R8, R9, Rsp, Rbx, Rdi, Rsi);
        }
    } else {
        RaxErrorStreak = 0;
    }

    uint64_t NewTotal = RipRingTotal.fetch_add(1, std::memory_order_relaxed) + 1;
    KevlarTelemetry::Get().TotalInsns.store(NewTotal, std::memory_order_relaxed);
    if ((KevlarGlobal::MaxInsns > 0 && NewTotal >= KevlarGlobal::MaxInsns) || KevlarGlobal::StopRequested) {
        if (KevlarGlobal::MaxInsns > 0 && NewTotal >= KevlarGlobal::MaxInsns && !KevlarGlobal::StopRequested) {
            KevlarGlobal::StopRequested = true;
            KevlarGlobal::SetStopReason("max_insns");
        }
        uc_emu_stop(Uc);
    }
}

void UnicornEmu::Hooks::OnDivWatch(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    uint8_t Code[16] = {};
    uc_mem_read(Uc, Addr, Code, (Size < 16) ? Size : 16);

    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Operands[ZYDIS_MAX_OPERAND_COUNT];
    if (ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Code, 16, &Instr, Operands))) {
        if (Instr.mnemonic == ZYDIS_MNEMONIC_DIV || Instr.mnemonic == ZYDIS_MNEMONIC_IDIV) {
            uint64_t Rax = 0, Rdx = 0, Rcx = 0, Rbx = 0, Rsi = 0, Rdi = 0, R8 = 0;
            uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
            uc_reg_read(Uc, UC_X86_REG_RDX, &Rdx);
            uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
            uc_reg_read(Uc, UC_X86_REG_RBX, &Rbx);
            uc_reg_read(Uc, UC_X86_REG_RSI, &Rsi);
            uc_reg_read(Uc, UC_X86_REG_RDI, &Rdi);
            uc_reg_read(Uc, UC_X86_REG_R8, &R8);

            uint64_t DriverRva = Addr - DRIVER_BASE_UC;
            const char* MnStr = (Instr.mnemonic == ZYDIS_MNEMONIC_DIV) ? "DIV" : "IDIV";

            uint64_t Divisor = 0;
            const char* DivisorReg = "???";
            if (Operands[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
                ZydisRegister Reg = Operands[0].reg.value;
                switch (Reg) {
                case ZYDIS_REGISTER_ECX: case ZYDIS_REGISTER_RCX: Divisor = Rcx; DivisorReg = "RCX"; break;
                case ZYDIS_REGISTER_EBX: case ZYDIS_REGISTER_RBX: Divisor = Rbx; DivisorReg = "RBX"; break;
                case ZYDIS_REGISTER_ESI: case ZYDIS_REGISTER_RSI: Divisor = Rsi; DivisorReg = "RSI"; break;
                case ZYDIS_REGISTER_EDI: case ZYDIS_REGISTER_RDI: Divisor = Rdi; DivisorReg = "RDI"; break;
                case ZYDIS_REGISTER_EDX: case ZYDIS_REGISTER_RDX: Divisor = Rdx; DivisorReg = "RDX"; break;
                case ZYDIS_REGISTER_EAX: case ZYDIS_REGISTER_RAX: Divisor = Rax; DivisorReg = "RAX"; break;
                case ZYDIS_REGISTER_R8D: case ZYDIS_REGISTER_R8: Divisor = R8; DivisorReg = "R8"; break;
                default: DivisorReg = "other"; break;
                }
            } else if (Operands[0].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                DivisorReg = "[mem]";
                void* HostPtr = UnicornMem::UcToHost(Operands[0].mem.disp.value);
                if (HostPtr && Instr.operand_width == 32) {
                    Divisor = *(uint32_t*)HostPtr;
                }
            }

            std::string Disasm = UnicornEmu::DisassembleAt(Uc, Addr);

            Logger::Log("{RED}[DIV WATCH] %s at RIP=0x%llx (drv+0x%llx): %s{RESET}\n",
                MnStr, Addr, DriverRva, Disasm.c_str());
            Logger::Log("{RED}  RAX=0x%llx RDX=0x%llx divisor(%s)=0x%llx%s{RESET}\n",
                Rax, Rdx, DivisorReg, Divisor, (Divisor == 0) ? " *** DIVIDE BY ZERO ***" : "");
        }
    }
}

void UnicornEmu::InstallDivWatch(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize) {
    uc_hook Hh;
    uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)Hooks::OnDivWatch, nullptr,
        DriverBase, DriverBase + DriverSize - 1);
    Logger::Log("{CYN}DIV watch installed: 0x%llx - 0x%llx{RESET}\n",
        DriverBase, DriverBase + DriverSize - 1);
}

void UnicornEmu::Hooks::OnHypervisorSharedPageRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    HypervisorSharedPageReadCount++;
    uint64_t Offset = Addr - HYPERVISOR_SHARED_PAGE_BASE_UC;

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    uint64_t DriverRva = (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) ? Rip - DRIVER_BASE_UC : Rip;

    uint64_t ReadVal = 0;
    if (Size <= 8) {
        void* HostPtr = UnicornMem::UcToHost(Addr);
        if (HostPtr) memcpy(&ReadVal, HostPtr, Size);
    }

    int Slot = HypervisorSharedPageLogIdx.fetch_add(1, std::memory_order_relaxed);
    auto& Entry = HypervisorSharedPageLog[Slot % 256];
    Entry.Rip = DriverRva;
    Entry.ReadOffset = Offset;
    Entry.Size = Size;
    Entry.Value = ReadVal;

    if (DIAG_IS_ENABLED()) {
        HvspReadEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.Rip = Rip;
        Ev.Base.AccessType = ACCESS_READ;
        DiagCenter::Instance().ResolveVaToModule(Rip, Ev.Base.ModuleBase, Ev.Base.ModuleRva, Ev.ModuleName, sizeof(Ev.ModuleName));
        {
            uint64_t TmpBase = 0;
            uint32_t TmpRva = 0;
            DiagCenter::Instance().ResolveVaToModule(Rip, TmpBase, TmpRva, Ev.ModuleName, sizeof(Ev.ModuleName));
            Ev.Base.ModuleBase = TmpBase;
            Ev.Base.ModuleRva = TmpRva;
        }
        Ev.Address = Addr;
        Ev.Offset = (uint32_t)Offset;
        Ev.Size = (uint32_t)Size;
        Ev.Value = ReadVal;
        const char* FieldName = "???";
        if (Offset == 0x00) FieldName = "TimeUpdateLock";
        else if (Offset == 0x04) FieldName = "Reserved0";
        else if (Offset == 0x08) FieldName = "QpcMultiplier";
        else if (Offset == 0x10) FieldName = "QpcBias";
        strncpy(Ev.FieldName, FieldName, sizeof(Ev.FieldName) - 1);
        Ev.DynamicUpdate = (Offset == 0x08) ? 1 : 0;
        DIAG_HVSP_READ(Ev);
    }

    if (HypervisorSharedPageReadCount <= 100) {
        const char* FieldName = "???";
        if (Offset == 0x00) FieldName = "TimeUpdateLock";
        else if (Offset == 0x04) FieldName = "Reserved0";
        else if (Offset == 0x08) FieldName = "QpcMultiplier";
        else if (Offset == 0x10) FieldName = "QpcBias";
        Logger::Log("{GRY}[HV_SHARED_PAGE_READ] offset=0x%03llx (%s) size=%d val=0x%llx RIP=drv+0x%llx{RESET}\n",
            Offset, FieldName, Size, ReadVal, DriverRva);
    }

    if (Offset >= 0x08 && Offset < 0x18) {
        uint64_t VirtQpcFreq = (uint64_t)GetVirtualQpcHz();
        uint64_t QpcMultiplier = (VirtQpcFreq > 0) ? ((10000000ULL << 32) / VirtQpcFreq) : 0;
        void* HostPtr = UnicornMem::UcToHost(HYPERVISOR_SHARED_PAGE_BASE_UC + 0x08);
        if (HostPtr) *(volatile uint64_t*)HostPtr = QpcMultiplier;
    }
}

void UnicornEmu::Hooks::OnBootEnvRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    (void)Type; (void)Value; (void)UserData;
    BootEnvReadCount++;
    uint64_t AllocBase = 0, AllocSize = 0;
    void* AllocHost = nullptr;
    uint64_t Offset = UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize)
        ? (Addr - AllocBase)
        : (Addr & 0xFFFULL);

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    uint64_t DriverRva = (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) ? Rip - DRIVER_BASE_UC : Rip;

    uint64_t ReadVal = 0;
    if (Size <= 8) {
        void* HostPtr = UnicornMem::UcToHost(Addr);
        if (HostPtr) memcpy(&ReadVal, HostPtr, Size);
    }

    int Slot = BootEnvLogIdx.fetch_add(1, std::memory_order_relaxed);
    auto& Entry = BootEnvLog[Slot % 128];
    Entry.Rip = DriverRva;
    Entry.ReadOffset = Offset;
    Entry.Size = Size;
    Entry.Value = ReadVal;

    if (BootEnvReadCount <= 100) {
        const char* FieldName = "???";
        if (Offset < 0x10) FieldName = "BootIdentifier";
        else if (Offset == 0x10) FieldName = "FirmwareType";
        else if (Offset == 0x18) FieldName = "BootFlags";
        Logger::Log("{GRY}[BOOT_ENV_READ] offset=0x%03llx (%s) size=%d val=0x%llx RIP=drv+0x%llx{RESET}\n",
            Offset, FieldName, Size, ReadVal, DriverRva);
    }
}

void UnicornEmu::Hooks::OnCodeIntegrityRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    (void)Type; (void)Value; (void)UserData;
    CodeIntegrityReadCount++;
    uint64_t AllocBase = 0, AllocSize = 0;
    void* AllocHost = nullptr;
    uint64_t Offset = UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize)
        ? (Addr - AllocBase)
        : (Addr & 0xFFFULL);

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    uint64_t DriverRva = (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) ? Rip - DRIVER_BASE_UC : Rip;

    uint64_t ReadVal = 0;
    if (Size <= 8) {
        void* HostPtr = UnicornMem::UcToHost(Addr);
        if (HostPtr) memcpy(&ReadVal, HostPtr, Size);
    }

    int Slot = CodeIntegrityLogIdx.fetch_add(1, std::memory_order_relaxed);
    auto& Entry = CodeIntegrityLog[Slot % 128];
    Entry.Rip = DriverRva;
    Entry.ReadOffset = Offset;
    Entry.Size = Size;
    Entry.Value = ReadVal;

    if (CodeIntegrityReadCount <= 100) {
        const char* FieldName = "???";
        if (Offset == 0x00) FieldName = "Options";
        else if (Offset == 0x04) FieldName = "HVCIOptions";
        else if (Offset == 0x08) FieldName = "Version";
        else if (Offset == 0x10) FieldName = "PolicyGuid";
        Logger::Log("{GRY}[CODE_INTEGRITY_READ] offset=0x%03llx (%s) size=%d val=0x%llx RIP=drv+0x%llx{RESET}\n",
            Offset, FieldName, Size, ReadVal, DriverRva);
    }
}
