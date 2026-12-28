#include "include/common.h"
#include "dbg_misc.h"
#include "core/debug/gdb_stub.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include "host/providers/static_export_provider.h"
#include "core/exec/unicorn_engine.h"
#include <mutex>
#include <unordered_map>

namespace {
std::mutex gDbgFilterMu;
std::unordered_map<uint64_t, bool> gDbgFilterStates;
} // namespace

ULONG h_DbgPrompt(PCCH Prompt, PCH Response, ULONG Length) {
    (void)Response;
    (void)Length;
    auto HostPrompt = UcPtr(Prompt);
    Logger::Log("{MAG}\tDbgPrompt: \"%s\"{RESET}\n", HostPrompt ? HostPrompt : "(null)");
    if (KdDebuggerEnabled == 0) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        if (Uc) {
            uint64_t OrigRsp = 0, OrigRip = 0, RetRip = 0;
            if (uc_reg_read(Uc, UC_X86_REG_RSP, &OrigRsp) == UC_ERR_OK &&
                uc_reg_read(Uc, UC_X86_REG_RIP, &OrigRip) == UC_ERR_OK &&
                OrigRsp != 0) {
                if (const auto* HostSp = (const uint64_t*)UnicornMem::UcToHost(OrigRsp)) {
                    RetRip = *HostSp;
                } else {
                    uc_mem_read(Uc, OrigRsp, &RetRip, sizeof(RetRip));
                }
                if (RetRip != 0) {
                    uint64_t UnwindRsp = OrigRsp + 8ULL;
                    uint64_t ScopeRip = (RetRip > 0) ? (RetRip - 1ULL) : RetRip;
                    uc_reg_write(Uc, UC_X86_REG_RSP, &UnwindRsp);
                    uc_reg_write(Uc, UC_X86_REG_RIP, &ScopeRip);
                    if (SehDispatch::DispatchException(Uc, 0x80000003u /*STATUS_BREAKPOINT*/, RetRip, 0)) {
                        uint64_t TargetRip = 0;
                        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
                        UnicornEmu::GetPendingSehResume().Active = true;
                        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
                        uc_emu_stop(Uc);
                        return 0;
                    }
                    uc_reg_write(Uc, UC_X86_REG_RSP, &OrigRsp);
                    uc_reg_write(Uc, UC_X86_REG_RIP, &OrigRip);
                }
            }
        }
    }
    return 0;
}

NTSTATUS h_KdChangeOption(ULONG Option, ULONG InBufferBytes, PVOID InBuffer, ULONG OutBufferBytes, PVOID OutBuffer, PULONG OutBufferNeeded) {
    (void)Option; (void)InBufferBytes; (void)InBuffer; (void)OutBufferBytes; (void)OutBuffer; (void)OutBufferNeeded;
    return 0xC0000354; // STATUS_DEBUGGER_INACTIVE
}

NTSTATUS h_KdSystemDebugControl(int Command, PVOID InputBuffer, ULONG InputBufferLength, PVOID OutputBuffer, ULONG OutputBufferLength, PULONG ReturnLength,
    /*KPROCESSOR_MODE*/ int PreviousMode) {
    (void)InputBuffer; (void)PreviousMode;
    Logger::Log("{MAG}\tKdSystemDebugControl: cmd=%d inLen=%u outLen=%u -> STATUS_DEBUGGER_INACTIVE{RESET}\n",
        Command, InputBufferLength, OutputBufferLength);
    auto HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    if (HostRetLen) *HostRetLen = 0;
    auto HostOutBuf = OutputBuffer ? UcPtr(OutputBuffer) : nullptr;
    if (HostOutBuf && OutputBufferLength > 0)
        memset(HostOutBuf, 0, OutputBufferLength);
    return (NTSTATUS)0xC0000354; // STATUS_DEBUGGER_INACTIVE
}

BOOLEAN h_KdRefreshDebuggerNotPresent() {
    return TRUE;
}

NTSTATUS h_KdDisableDebugger() {
    return (NTSTATUS)0xC0000354; // STATUS_DEBUGGER_INACTIVE
}

NTSTATUS h_KdEnableDebugger() {
    return (NTSTATUS)0xC0000354; // STATUS_DEBUGGER_INACTIVE
}

void h_DbgBreakPointWithStatus(ULONG Status) {
    Logger::Log("{MAG}\tDbgBreakPointWithStatus(0x%08x){RESET}\n", (unsigned)Status);
    if (!GdbStub::IsActive())
        return;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return;

    uint64_t Rsp = 0, RetRip = 0;
    if (uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) == UC_ERR_OK &&
        Rsp != 0 && uc_mem_read(Uc, Rsp, &RetRip, sizeof(RetRip)) == UC_ERR_OK && RetRip != 0) {
        uint64_t PoppedRsp = Rsp + 8ULL;
        uc_reg_write(Uc, UC_X86_REG_RSP, &PoppedRsp);
        uc_reg_write(Uc, UC_X86_REG_RIP, &RetRip);
        bool Redirected = false;
        uint64_t NewRip = 0;
        GdbStub::NotifyTrap(Uc, RetRip, 5 /*SIGTRAP*/, &Redirected, &NewRip, /*WillReenterAtTrapRip=*/true);
        if (!KevlarGlobal::StopRequested) {
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = Redirected ? NewRip : RetRip;
        }
        uc_emu_stop(Uc);
        return;
    }

    uint64_t CurRip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &CurRip);
    GdbStub::NotifyTrap(Uc, CurRip, 5 /*SIGTRAP*/);
}

void h_DbgBreakPoint() {
    h_DbgBreakPointWithStatus(0);
}

NTSTATUS h_DbgSetDebugFilterState(uint32_t ComponentId, uint32_t Level, uint8_t State) {
    const uint64_t Key = ((uint64_t)ComponentId << 32) | (uint64_t)Level;
    std::lock_guard<std::mutex> G(gDbgFilterMu);
    gDbgFilterStates[Key] = (State != 0);
    return STATUS_SUCCESS;
}

void DbgMiscResetAll() {
    std::lock_guard<std::mutex> G(gDbgFilterMu);
    gDbgFilterStates.clear();
}
