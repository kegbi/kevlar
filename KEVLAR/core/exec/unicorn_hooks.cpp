#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include <PEMapper/pefile.h>
#include "host/providers/provider.h"
#include "host/providers/ntoskrnl_provider.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exception/seh_dispatch.h"
#include "core/debug/gdb_stub.h"
#include "api/nt/nt_memory.h"
#include "api/ke/ke_misc.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <SymParser/symparser.hpp>
#include <intrin.h>
#include <unordered_set>

#include "core/exec/x64_regs.h"

std::atomic<int> DrvObjReadCount{0};

static bool UcReadU64(uc_engine* Uc, uint64_t UcAddr, uint64_t& Out) {
    void* Host = UnicornMem::UcToHost(UcAddr);
    if (Host) {
        Out = *(uint64_t*)Host;
        return true;
    }
    uc_err Err = uc_mem_read(Uc, UcAddr, &Out, 8);
    return Err == UC_ERR_OK;
}

static bool UcReadApiFrame(uc_engine* Uc, uint64_t Rsp, uint64_t& OutRetRip, uint64_t (&OutArgs)[12]) {
    // [RSP] = RetRip, [RSP+0x28 .. RSP+0x88) = 12 stack args (136 bytes total)
    static constexpr size_t kFrameSize = 0x28 + 12 * 8;
    uint64_t Base = 0, AllocSize = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Rsp, Base, Host, AllocSize) && Host &&
        (Rsp - Base) + kFrameSize <= AllocSize) {
        const uint8_t* P = static_cast<const uint8_t*>(Host) + (Rsp - Base);
        memcpy(&OutRetRip, P, 8);
        memcpy(OutArgs, P + 0x28, 12 * 8);
        return true;
    }
    uint8_t Buf[kFrameSize] = {};
    if (uc_mem_read(Uc, Rsp, Buf, kFrameSize) == UC_ERR_OK) {
        memcpy(&OutRetRip, Buf, 8);
        memcpy(OutArgs, Buf + 0x28, 12 * 8);
        return true;
    }
    OutRetRip = 0;
    UcReadU64(Uc, Rsp, OutRetRip);
    for (int I = 0; I < 12; ++I) {
        OutArgs[I] = 0;
        UcReadU64(Uc, Rsp + 0x28 + I * 8, OutArgs[I]);
    }
    return false;
}

std::atomic<int> ModListReadCount{0};
std::atomic<int> NtoskrnlReadCount{0};
std::atomic<int> NtoskrnlCodeReadCount{0};
std::atomic<int> NtoskrnlEdataReadCount{0};
std::atomic<int> NtoskrnlDataReadCount{0};
std::atomic<int> NtoskrnlGapReadCount{0};
std::atomic<int> NtoskrnlNoModCount{0};
std::atomic<int> NtoskrnlHdrReadCount{0};
std::atomic<int> NtoskrnlRdataReadCount{0};
std::atomic<int> NtoskrnlPdataReadCount{0};
std::atomic<int> NtoskrnlIdataReadCount{0};
std::atomic<int> NtoskrnlGfidsReadCount{0};
HdrReadEntry HdrRingBuf[64];
std::atomic<int> HdrRingIdx{0};
std::atomic<int> HdrFirstLogged{0};
std::atomic<int> DrvSelfReadCount{0};
std::atomic<int> DrvSelfHdrReadCount{0};
std::atomic<int> DrvSelfIatReadCount{0};
EdataReadEntry EdataRingBuf[32];
std::atomic<int> EdataRingIdx{0};
OrdReadEntry OrdRingBuf[64];
std::atomic<int> OrdRingIdx{0};
std::atomic<int> OrdinalReadCount{0};
std::atomic<int> FuncAddrReadCount{0};
std::atomic<int> EdataFirstLogged{0};
RipRaxEntry RipRingBuf[RIP_RING_SIZE];
std::atomic<int> RipRingIdx{0};
std::atomic<uint64_t> RipRingTotal{0};
SysModCallEntry SysModRing[SYSMOD_RING_SIZE];
std::atomic<int> SysModRingIdx{0};

struct HookCallResult {
    uint64_t RetVal;
    DWORD ExceptionCode;
    bool Crashed;
};

static HookCallResult CallHookSafe(void* Func, uint64_t Rcx, uint64_t Rdx, uint64_t R8, uint64_t R9, uint64_t* StackArgs, uint8_t KnownWidth = 0xFF) {
    HookCallResult Result = { 0, 0, false };
    using FnCall = uint64_t(__fastcall*)(...);
    auto Fn = (FnCall)Func;
    __try {
        Result.RetVal = Fn(
            Rcx, Rdx, R8, R9,
            StackArgs[0], StackArgs[1], StackArgs[2], StackArgs[3],
            StackArgs[4], StackArgs[5], StackArgs[6], StackArgs[7],
            StackArgs[8], StackArgs[9], StackArgs[10], StackArgs[11]
        );
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Result.Crashed = true;
        Result.ExceptionCode = GetExceptionCode();
    }
    if (!Result.Crashed) {
        // Enforce x86-64 zero-extension on narrow/void C++ hook return types so upper bits of
        // host RAX (e.g. from UcPtr/ResolveEnginePteOverrideHostPtr before `mov al, 1; ret`)
        // never leak host ASLR addresses or corrupt 32/64-bit guest return comparisons.
        const uint8_t Width = (KnownWidth != 0xFF) ? KnownWidth : Provider::GetHookReturnWidth(Func);
        if (Width == 0) {
            Result.RetVal = 0;
        } else if (Width == 1) {
            Result.RetVal &= 0xFFULL;
        } else if (Width == 2) {
            Result.RetVal &= 0xFFFFULL;
        } else if (Width == 4) {
            Result.RetVal &= 0xFFFFFFFFULL;
        }
    }
    return Result;
}

void UnicornEmu::Hooks::OnSysModExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
        return;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    SysModFuncEntry LocalEntry;
    bool FoundInCache = false;
    {
        std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
        auto It = SysModFuncCache.find(Addr);
        if (It != SysModFuncCache.end()) {
            LocalEntry = It->second;
            FoundInCache = true;
        }
    }
    SysModFuncEntry* Entry = FoundInCache ? &LocalEntry : nullptr;

    if (!Entry) {
        if (UnicornEmu::IsSysModMissCached(Addr)) {
            return;
        }
        std::string ResolvedExportName;
        for (auto& Mod : UnicornEmu::MappedSysMods) {
            if (Addr >= Mod.UcBase && Addr < Mod.UcBase + Mod.Size) {
                uint64_t Rva = Addr - Mod.UcBase;
                const char* ExportName = UnicornEmu::TryResolveSysModExport(Mod, Rva, ResolvedExportName);
                if (!ExportName) {
                    uint64_t Rsp = 0;
                    uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
                    uint64_t RetAddr = 0;
                    UcReadU64(Uc, Rsp, RetAddr);
                    bool CalledFromOutside = (RetAddr < Mod.UcBase || RetAddr >= Mod.UcBase + Mod.Size);
                    if (CalledFromOutside) {
                        Logger::Log("{YEL}SysMod exec: {WHT}%s!<unknown> {GRY}RVA=0x%llx caller=0x%llx {YEL}-> forcing RET 0{RESET}\n", Mod.Name.c_str(), Rva, RetAddr);
                        uint64_t Zero = 0;
                        uc_reg_write(Uc, UC_X86_REG_RAX, &Zero);
                        Rsp += 8;
                        uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
                        uc_reg_write(Uc, UC_X86_REG_RIP, &RetAddr);
                    } else {
                        UnicornEmu::RecordSysModMiss(Addr);
                    }
                    return;
                }
                LocalEntry.UcBase = Mod.UcBase;
                LocalEntry.Size = Mod.Size;
                LocalEntry.ModName = Mod.Name;
                LocalEntry.FuncName = ExportName;
                LocalEntry.HostFunc = nullptr;
                LocalEntry.IsPassthrough = false;
                LocalEntry.IsKnown = false;
                {
                    std::shared_lock<std::shared_mutex> Guard(Provider::ProviderLock);
                    if (Provider::function_providers.contains(LocalEntry.FuncName)) {
                        LocalEntry.HostFunc = Provider::function_providers[LocalEntry.FuncName];
                        LocalEntry.IsKnown = true;
                    } else if (Provider::passthrough_provider_cache.contains(LocalEntry.FuncName)) {
                        LocalEntry.HostFunc = Provider::passthrough_provider_cache[LocalEntry.FuncName];
                        LocalEntry.IsPassthrough = true;
                        LocalEntry.IsKnown = true;
                    }
                }
                if (!LocalEntry.HostFunc) {
                    bool AllowNtdllPassthrough = Provider::IsSafeNtdllPassthrough(ExportName);
                    auto NtdllAddr = AllowNtdllPassthrough
                        ? (PVOID)GetProcAddress(GetModuleHandleA("ntdll.dll"), ExportName)
                        : nullptr;
                    if (NtdllAddr) {
                        LocalEntry.HostFunc = NtdllAddr;
                        LocalEntry.IsPassthrough = true;
                        LocalEntry.IsKnown = true;
                        {
                            std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
                            Provider::passthrough_provider_cache[LocalEntry.FuncName] = NtdllAddr;
                        }
                    }
                }
                {
                    std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
                    SysModFuncCache[Addr] = LocalEntry;
                }
                Entry = &LocalEntry;
                break;
            }
        }
    }

    if (!Entry) return;

    if (Entry->IsKnown && Entry->HostFunc) {
        if (Entry->IsPassthrough) {
            std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
            auto Pit = Provider::function_providers.find(Entry->FuncName);
            if (Pit != Provider::function_providers.end()) {
                Entry->HostFunc = Pit->second;
                Entry->IsPassthrough = false;
                std::lock_guard<std::mutex> CGuard(SysModFuncCacheLock);
                auto Cit = SysModFuncCache.find(Addr);
                if (Cit != SysModFuncCache.end()) {
                    Cit->second.HostFunc = Pit->second;
                    Cit->second.IsPassthrough = false;
                }
            }
        }
        if (DiagnosticHooksEnabled || Entry->FuncName.find("NtQuerySystemInformation") != std::string::npos)
            Logger::Log("{YEL}SysMod: {WHT}%s!%s {GRY}(0x%llx)%s{RESET}\n", Entry->ModName.c_str(), Entry->FuncName.c_str(), Addr,
                Entry->IsPassthrough ? " [PASSTHROUGH]" : " [custom]");
        uint64_t Rcx = 0, Rdx = 0, R8 = 0, R9 = 0, Rsp = 0;
        UnicornRegs::ReadApiArgs(Uc, Rcx, Rdx, R8, R9, Rsp);
        uint64_t StackArgs[12] = { 0 };
        uint64_t CallerRip = 0;
        UcReadApiFrame(Uc, Rsp, CallerRip, StackArgs);
        LARGE_INTEGER HookEntryQpc;
        QueryPerformanceCounter(&HookEntryQpc);
        const int64_t EntryPauseTicks = GetTotalHostPauseQpcTicks();
        HookCallResult CallResult{};
        {
            GdbStub::ScopedHostCallback HostCb(Uc);
            CallResult = CallHookSafe(Entry->HostFunc, Rcx, Rdx, R8, R9, StackArgs);
        }
        LARGE_INTEGER HookExitQpc;
        QueryPerformanceCounter(&HookExitQpc);
        const int64_t PauseDelta = GetTotalHostPauseQpcTicks() - EntryPauseTicks;
        const int64_t NetHookTicks = (HookExitQpc.QuadPart - HookEntryQpc.QuadPart) - (PauseDelta > 0 ? PauseDelta : 0);
        if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
            UnicornEmu::HookTimeAccumulated.fetch_add(NetHookTicks, std::memory_order_acq_rel);
        }
        if (UnicornEmu::GetPendingSehResume().Active || SehDispatch::IsPendingFilterDispatch()) {
            return;
        }
        uint64_t RetVal = CallResult.RetVal;
        if (CallResult.Crashed) {
            Logger::Log("{RED}SYSMOD HOOK CRASH in '%s!%s'! Exception 0x%08x RCX=%llx RDX=%llx R8=%llx R9=%llx{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), CallResult.ExceptionCode, Rcx, Rdx, R8, R9);
            RetVal = 0xC0000005ULL;
        }
        uc_reg_write(Uc, UC_X86_REG_RAX, &RetVal);
        {
            uint64_t DrvCallerRva = (CallerRip >= DRIVER_BASE_UC && CallerRip < DRIVER_BASE_UC + 0x10000000ULL)
                ? (CallerRip - DRIVER_BASE_UC) : 0;
            KevlarTelemetry::RecordApi(Entry->FuncName.c_str(), DrvCallerRva, false);
        }
        if (RetVal >= 0x80000000ULL && RetVal <= 0xFFFFFFFFULL) {
            bool IsExpectedError = false;
            switch ((uint32_t)RetVal) {
            case 0x80000005:
            case 0x80000006:
            case 0x8000001A:
            case 0xC0000003:
            case 0xC0000004:
            case 0xC000000B:
            case 0xC0000023:
            case 0xC00000BB:
            case 0xC0000100:
            case 0xC0000141:
            case 0xC0000225:
            case 0xC0000034:
            case 0xC000007A:
            case 0xC0020017:
                IsExpectedError = true;
                break;
            }
            uint64_t DrvOffset = 0;
            const char* CallerTag = "unknown";
            if (CallerRip >= DRIVER_BASE_UC && CallerRip < DRIVER_BASE_UC + 0x10000000ULL) {
                DrvOffset = CallerRip - DRIVER_BASE_UC;
                CallerTag = "drv";
            } else {
                for (auto& M : MappedSysMods) {
                    if (CallerRip >= M.UcBase && CallerRip < M.UcBase + M.Size) {
                        DrvOffset = CallerRip - M.UcBase;
                        CallerTag = M.Name.c_str();
                        break;
                    }
                }
            }
            if (!IsExpectedError) {
                Logger::Log("{RED}SysMod ERROR: {WHT}%s!%s {RED}-> 0x%08x {GRY}caller=%s+0x%llx{RESET}\n",
                    Entry->ModName.c_str(), Entry->FuncName.c_str(), (uint32_t)RetVal, CallerTag, DrvOffset);
            }
        }
        if (DiagnosticHooksEnabled)
            Logger::Log("{YEL}SysMod: {WHT}%s!%s {GRN}-> {WHT}0x%llx {GRY}caller=0x%llx{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), RetVal, CallerRip);
        int SlotIdx = SysModRingIdx.fetch_add(1, std::memory_order_relaxed);
        auto& Rec = SysModRing[SlotIdx % SYSMOD_RING_SIZE];
        Rec.CallerRip = CallerRip;
        Rec.FuncAddr = Addr;
        Rec.RetVal = RetVal;
        {
            std::lock_guard<std::mutex> CGuard(SysModFuncCacheLock);
            auto Cit = SysModFuncCache.find(Addr);
            Rec.FuncName = (Cit != SysModFuncCache.end()) ? Cit->second.FuncName.c_str() : "";
        }
        Rsp += 8;
        uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
        uc_reg_write(Uc, UC_X86_REG_RIP, &CallerRip);
    } else {
        uint64_t Rsp = 0;
        uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
        uint64_t RetAddr = 0;
        UcReadU64(Uc, Rsp, RetAddr);
        bool CalledFromOutside = (RetAddr < Entry->UcBase || RetAddr >= Entry->UcBase + Entry->Size);
        if (CalledFromOutside) {
            uint64_t DrvCallerRva = (RetAddr >= DRIVER_BASE_UC && RetAddr < DRIVER_BASE_UC + 0x10000000ULL)
                ? (RetAddr - DRIVER_BASE_UC) : 0;
            if (Entry->FuncName == "ExRaiseStatus") {
                uint64_t Rcx = 0;
                uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
                uint32_t ExCode = (uint32_t)Rcx;
                KevlarTelemetry::RecordApi("ExRaiseStatus", DrvCallerRva, false);
                Rsp += 8;
                uint64_t ScopeRip = (RetAddr > 0) ? (RetAddr - 1) : RetAddr;
                uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
                uc_reg_write(Uc, UC_X86_REG_RIP, &ScopeRip);
                Logger::Log("{MAG}SysMod: {WHT}%s!ExRaiseStatus(0x%08x) {GRY}caller=0x%llx -> SEH dispatch{RESET}\n",
                    Entry->ModName.c_str(), ExCode, RetAddr);
                if (SehDispatch::DispatchException(Uc, ExCode, 0)) {
                    uint64_t TargetRip = 0;
                    uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
                    UnicornEmu::GetPendingSehResume().Active = true;
                    UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            KevlarTelemetry::RecordApi(Entry->FuncName.c_str(), DrvCallerRva, true);
            Logger::Log("{RED}SysMod UNHANDLED: {WHT}%s!%s {GRY}(0x%llx) {RED}-> forcing RET 0{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), Addr);
            uint64_t Zero = 0;
            uc_reg_write(Uc, UC_X86_REG_RAX, &Zero);
            Rsp += 8;
            uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
            uc_reg_write(Uc, UC_X86_REG_RIP, &RetAddr);
        } else {
            Logger::Log("{YEL}SysMod internal: {WHT}%s!%s {GRY}(0x%llx) {YEL}-> letting execute{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), Addr);
        }
    }
}

void UnicornEmu::Hooks::OnSentinelExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    if (Addr == SENTINEL_RET_ADDR) {
        uc_emu_stop(Uc);
        return;
    }
    if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
        return;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    const StubEntry* EntryPtr = UnicornEmu::LookupSentinelSlot(Addr);
    StubEntry EntryCopy;
    if (!EntryPtr) {
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::EngineLock);
        auto It = UnicornEmu::SentinelMap.find(Addr);
        if (It == UnicornEmu::SentinelMap.end()) {
            uint64_t AlignedAddr = Addr & ~0xFULL;
            It = UnicornEmu::SentinelMap.find(AlignedAddr);
            if (It == UnicornEmu::SentinelMap.end()) {
                return;
            }
        }
        EntryCopy = It->second;
        EntryPtr = &EntryCopy;
    }
    const StubEntry& Entry = *EntryPtr;
    LARGE_INTEGER HookEntryQpc;
    QueryPerformanceCounter(&HookEntryQpc);
    const int64_t EntryPauseTicks = GetTotalHostPauseQpcTicks();
    uint64_t Rcx = 0, Rdx = 0, R8 = 0, R9 = 0, Rsp = 0, Rax = 0;
    UnicornRegs::ReadApiArgs(Uc, Rcx, Rdx, R8, R9, Rsp, &Rax);
    uint64_t RetRip = 0;
    uint64_t StackArgs[12] = { 0 };
    UcReadApiFrame(Uc, Rsp, RetRip, StackArgs);
    static thread_local const char* HookRing[16] = {};
    static thread_local int HookRingIdx = 0;
    static thread_local const char* LastHookName = nullptr;
    if (DiagnosticHooksEnabled)
        Logger::Log("{YEL}>> {WHT}%s {GRY}(RCX=%llx RDX=%llx R8=%llx R9=%llx) caller=0x%llx{RESET}\n",
            Entry.Name.c_str(), Rcx, Rdx, R8, R9, RetRip);

    const char* StableName = (EntryPtr != &EntryCopy) ? EntryPtr->Name.c_str() : "";
    HookRing[HookRingIdx % 16] = StableName;
    HookRingIdx++;
    LastHookName = StableName;
    {
        uint64_t CallerRva = (RetRip >= DRIVER_BASE_UC && RetRip < DRIVER_BASE_UC + 0x10000000ULL) ? (RetRip - DRIVER_BASE_UC) : 0;
        KevlarTelemetry::RecordApi(Entry.Name.c_str(), CallerRva, Entry.IsUnimplStub);
    }

    if (Entry.IsChkstk) {
        uint64_t StackFloorUc = STACK_BASE_UC;
        uint64_t StackTopUc = STACK_BASE_UC + STACK_SIZE_UC;
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            uint64_t TibBase = 0, TibLimit = 0;
            if (UcReadU64(Uc, GsBase + 0x08ULL, TibBase) &&
                UcReadU64(Uc, GsBase + 0x10ULL, TibLimit) &&
                TibBase > TibLimit) {
                StackTopUc = TibBase;
                StackFloorUc = TibLimit;
            }
        }
        uint64_t DownwardSpace = (Rsp >= StackFloorUc) ? (Rsp - StackFloorUc) : 0;
        const bool Underflow = (Rax > Rsp);
        uint64_t FutureRsp = Underflow ? 0 : (Rsp - Rax);
        std::string ReturnDisasm = UnicornEmu::DisassembleAt(Uc, RetRip);

        Logger::Log("{MAG}[CHKSTK] probeSize(RAX)=0x%llx currentRsp=0x%llx futureRsp=0x%llx stackBase=0x%llx stackTop=0x%llx downwardSpace=0x%llx return=0x%llx{RESET}\n",
            Rax, Rsp, FutureRsp, StackFloorUc, StackTopUc, DownwardSpace, RetRip);
        Logger::Log("{MAG}[CHKSTK] return instruction: %s{RESET}\n", ReturnDisasm.c_str());

        for (int I = 0; I < 6; I++) {
            uint64_t StackVal = 0;
            uc_mem_read(Uc, Rsp + I * 8, &StackVal, 8);
            Logger::Log("{MAG}[CHKSTK] [RSP+0x%02x] = 0x%016llx{RESET}\n", I * 8, StackVal);
        }

        if (Underflow || FutureRsp < StackFloorUc) {
            Logger::Log("{RED}[CHKSTK] probe exceeds emulated stack reserve: futureRsp=0x%llx stackBase=0x%llx underflow=%d{RESET}\n",
                FutureRsp, StackFloorUc, Underflow ? 1 : 0);
        }

        uc_reg_write(Uc, UC_X86_REG_RAX, &Rax);
        return;
    }
    if (Entry.LogCallstack) {
        Logger::Log("{RED}[CALLSTACK @ %s] Walking stack from RSP=0x%llx:{RESET}\n", Entry.Name.c_str(), Rsp);
        for (uint64_t Scan = Rsp; Scan < Rsp + 0x200 && Scan < STACK_BASE_UC + STACK_SIZE_UC; Scan += 8) {
            uint64_t Val = 0;
            UcReadU64(Uc, Scan, Val);
            if (Val == 0) continue;
            bool InDriver = (Val >= DRIVER_BASE_UC && Val < DRIVER_BASE_UC + 0x10000000ULL);
            if (InDriver) {
                uint64_t Rva = Val - DRIVER_BASE_UC;
                Logger::Log("{GRY}  [SP+0x%llx] 0x%llx (drv+0x%llx){RESET}\n", Scan - Rsp, Val, Rva);
            }
        }
    }
    HookCallResult CallResult{};
    {
        GdbStub::ScopedHostCallback HostCb(Uc);
        CallResult = CallHookSafe(Entry.HostFunc, Rcx, Rdx, R8, R9, StackArgs, Entry.ReturnWidth);
    }
    if (UnicornEmu::GetPendingSehResume().Active || SehDispatch::IsPendingFilterDispatch()) {
        LARGE_INTEGER HookExitQpc;
        QueryPerformanceCounter(&HookExitQpc);
        const int64_t PauseDelta = GetTotalHostPauseQpcTicks() - EntryPauseTicks;
        const int64_t NetHookTicks = (HookExitQpc.QuadPart - HookEntryQpc.QuadPart) - (PauseDelta > 0 ? PauseDelta : 0);
        if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
            UnicornEmu::HookTimeAccumulated.fetch_add(NetHookTicks, std::memory_order_acq_rel);
        }
        return;
    }
    uint64_t RetVal = CallResult.RetVal;
    if ((RetVal & 0xFFFFFFFF) == 0xC0000034) {
        Logger::Log("{RED}[TRACE-0x34] %s returned STATUS_OBJECT_NAME_NOT_FOUND! caller=drv+0x%llx RCX=%llx RDX=%llx R8=%llx R9=%llx{RESET}\n",
            Entry.Name.c_str(), RetRip - DRIVER_BASE_UC, Rcx, Rdx, R8, R9);
        for (uint64_t Scan = Rsp; Scan < Rsp + 0x100 && Scan < STACK_BASE_UC + STACK_SIZE_UC; Scan += 8) {
            uint64_t Val = 0;
            UcReadU64(Uc, Scan, Val);
            if (Val == 0) continue;
            bool InDriver = (Val >= DRIVER_BASE_UC && Val < DRIVER_BASE_UC + 0x10000000ULL);
            if (InDriver) {
                uint64_t Rva = Val - DRIVER_BASE_UC;
                Logger::Log("{RED}  [SP+0x%llx] drv+0x%llx{RESET}\n", Scan - Rsp, Rva);
            }
        }
    }
    if (CallResult.Crashed) {
        Logger::Log("{RED}HOOK CRASH in '%s'! Exception 0x%08x RCX=%llx RDX=%llx{RESET}\n",
            Entry.Name.c_str(), CallResult.ExceptionCode, Rcx, Rdx);
        Logger::Log("{RED}Last 16 hooks:{RESET}\n");
        for (int I = (HookRingIdx > 16 ? HookRingIdx - 16 : 0); I < HookRingIdx; I++)
            Logger::Log("{RED}  [%d] %s{RESET}\n", I, HookRing[I % 16] ? HookRing[I % 16] : "");
        RetVal = 0xC0000005ULL;
        if (Entry.Name.find("KeBugCheck") != std::string::npos) {
            Logger::Log("{RED}KeBugCheck hook crashed — stopping emulation to prevent loop{RESET}\n");
            uc_emu_stop(Uc);
        }
    }
    uc_reg_write(Uc, UC_X86_REG_RAX, &RetVal);
    if (DiagnosticHooksEnabled)
        Logger::Log("{GRY}<< %s -> 0x%llx{RESET}\n", Entry.Name.c_str(), RetVal);
    LARGE_INTEGER HookExitQpc;
    QueryPerformanceCounter(&HookExitQpc);
    const int64_t PauseDelta = GetTotalHostPauseQpcTicks() - EntryPauseTicks;
    const int64_t NetHookTicks = (HookExitQpc.QuadPart - HookEntryQpc.QuadPart) - (PauseDelta > 0 ? PauseDelta : 0);
    if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
        UnicornEmu::HookTimeAccumulated.fetch_add(NetHookTicks, std::memory_order_acq_rel);
    }
}

bool UnicornEmu::LookupCachedSysModFunc(uint64_t Addr, std::string& OutFuncName, bool& OutIsKnown) {
    std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
    auto It = SysModFuncCache.find(Addr);
    if (It == SysModFuncCache.end()) {
        return false;
    }
    OutFuncName = It->second.FuncName;
    OutIsKnown = It->second.IsKnown;
    return true;
}
