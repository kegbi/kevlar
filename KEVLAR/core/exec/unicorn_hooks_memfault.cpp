#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/debug/gdb_stub.h"
#include "core/exception/seh_dispatch.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "api/nt/nt_memory.h"
#include "host/config/config.h"
#include <Logger/Logger.h>

namespace {

bool NotifyGdbUnhandledMemFault(uc_engine* Uc, uint64_t TrapRip, uint8_t SignalNo) {
    if (!GdbStub::IsActive())
        return false;
    bool Redirected = false;
    uint64_t NewRip = 0;
    GdbStub::NotifyTrap(Uc, TrapRip, SignalNo, &Redirected, &NewRip);
    if (Redirected && !KevlarGlobal::StopRequested) {
        uc_reg_write(Uc, UC_X86_REG_RIP, &NewRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = NewRip;
        uc_emu_stop(Uc);
        return true;
    }
    return false;
}

} // namespace

bool UnicornEmu::Hooks::OnMemFetchUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    (void)Type;
    if (Addr == SENTINEL_RET_ADDR) {
        Logger::Log("{CYN}Reached SENTINEL_RET_ADDR - stopping emulation{RESET}\n");
        uc_emu_stop(Uc);
        return false;
    }
    GuestPageTables::FlushPendingWriteThrough(Uc);
    uint32_t OvPerms = 0;
    if (GuestPageTables::TryMapCr3OverridePageOnEngine(Uc, Addr & ~0xFFFULL, OvPerms)) {
        return ((OvPerms & UC_PROT_EXEC) == 0) ? OnMemAccessProt(Uc, UC_MEM_FETCH_PROT, Addr, Size, Value, UserData) : true;
    }
    const bool BlockedByGuestPte = GuestPageTables::IsEnginePageBlockedByGuestPte(Uc, Addr & ~0xFFFULL);
    uint64_t AllocBase = 0;
    void* AllocHost = nullptr;
    uint64_t AllocSize = 0;
    if (!BlockedByGuestPte && UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize)) {
        uint64_t PageAddr = Addr & ~0xFFFULL;
        uint32_t Perms = UnicornMem::GetPageProtection(PageAddr, UC_PROT_ALL);
        void* HostPage = (uint8_t*)AllocHost + (PageAddr - AllocBase);
        uc_err Err = UC_ERR_OK;
        {
            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
            Err = uc_mem_map_ptr(Uc, PageAddr, 0x1000, Perms, HostPage);
        }
        if ((Perms & UC_PROT_EXEC) == 0) {
            return OnMemAccessProt(Uc, UC_MEM_FETCH_PROT, Addr, Size, Value, UserData);
        }
        if (Err == UC_ERR_OK) {
            return true;
        }
    }
    if (!BlockedByGuestPte) {
        if (void* ProcHostPage = ProcessVmManager::ResolveVaToHostPtr(Addr & ~0xFFFULL)) {
            uint64_t PageAddr = Addr & ~0xFFFULL;
            uint32_t Perms = UnicornMem::GetPageProtection(PageAddr, UC_PROT_ALL);
            uc_err Err = UC_ERR_OK;
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                Err = uc_mem_map_ptr(Uc, PageAddr, 0x1000, Perms, ProcHostPage);
            }
            if ((Perms & UC_PROT_EXEC) == 0) {
                return OnMemAccessProt(Uc, UC_MEM_FETCH_PROT, Addr, Size, Value, UserData);
            }
            if (Err == UC_ERR_OK) {
                return true;
            }
        }
    }
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    Logger::Log("{RED}FETCH UNMAPPED at {WHT}0x%llx {GRY}(RIP=0x%llx size=%d){RESET}\n", Addr, Rip, Size);

    if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Addr, 8ULL)) {
        uint64_t TargetRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
        uc_emu_stop(Uc);
        Logger::Log("{CYN}FETCH UNMAPPED: SEH accepted fault at 0x%llx -> resume at 0x%llx{RESET}\n", Addr, TargetRip);
        return false;
    }

    Logger::Log("{RED}FETCH UNMAPPED unhandled at 0x%llx (RIP=0x%llx) — stopping emulation{RESET}\n", Addr, Rip);
    if (NotifyGdbUnhandledMemFault(Uc, Addr ? Addr : Rip, 11 /*SIGSEGV*/))
        return false;
    uc_emu_stop(Uc);
    return false;
}

bool UnicornEmu::Hooks::OnMemWriteUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    (void)Type; (void)UserData;
    uint64_t PageAddr = Addr & ~0xFFFULL;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    uint32_t OvWritePerms = 0;
    if (GuestPageTables::TryMapCr3OverridePageOnEngine(Uc, PageAddr, OvWritePerms)) {
        return ((OvWritePerms & UC_PROT_WRITE) == 0) ? OnMemAccessProt(Uc, UC_MEM_WRITE_PROT, Addr, Size, Value, UserData) : true;
    }

    if (Addr < 0x10000) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        Logger::Log("{RED}WRITE UNMAPPED LOW: {WHT}0x%llx {GRY}(size=%d val=0x%llx RIP=0x%llx){RESET}\n", Addr, Size, Value, Rip);
        if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Addr, 1ULL)) {
            uint64_t TargetRip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
            uc_emu_stop(Uc);
            Logger::Log("{CYN}WRITE UNMAPPED LOW: SEH accepted fault 0x%llx -> resume at 0x%llx{RESET}\n", Addr, TargetRip);
            return false;
        }
        Logger::Log("{RED}WRITE UNMAPPED LOW: no SEH handler for 0x%llx{RESET}\n", Addr);
        if (NotifyGdbUnhandledMemFault(Uc, Rip, 11 /*SIGSEGV*/))
            return false;
        uc_emu_stop(Uc);
        return false;
    }

    if (PageAddr >= HYPERSPACE_BASE_UC && PageAddr < HYPERSPACE_BASE_UC + HYPERSPACE_SIZE_UC && HyperspaceBlock) {
        uint64_t PageOffset = PageAddr - HYPERSPACE_BASE_UC;
        void* HostPage = (uint8_t*)HyperspaceBlock + PageOffset;
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        uc_err Err = uc_mem_map_ptr(Uc, PageAddr, 0x1000, UC_PROT_ALL, HostPage);
        if (Err == UC_ERR_OK)
            return true;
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
        if ((Perms & UC_PROT_WRITE) == 0) {
            return OnMemAccessProt(Uc, UC_MEM_WRITE_PROT, Addr, Size, Value, UserData);
        }
        if (Err == UC_ERR_OK) {
            return true;
        }
    }
    if (GuestPageTables::IsSelfRefVa(PageAddr)) {
        if (GuestPageTables::TryMapSelfRefPageOnEngine(Uc, PageAddr)) {
            GuestPageTables::ApplySelfRefWriteThrough(Uc, Addr, Size, (uint64_t)Value);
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
            if ((Perms & UC_PROT_WRITE) == 0) {
                return OnMemAccessProt(Uc, UC_MEM_WRITE_PROT, Addr, Size, Value, UserData);
            }
            if (Err == UC_ERR_OK) {
                return true;
            }
        }
    }
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    if (SehDispatch::DispatchException(Uc, STATUS_ACCESS_VIOLATION_EX, Addr, 1ULL)) {
        uint64_t TargetRip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
        uc_emu_stop(Uc);
        if (DiagnosticHooksEnabled)
            Logger::Log("{CYN}WRITE UNMAPPED: SEH accepted fault at 0x%llx -> resume at 0x%llx{RESET}\n", Addr, TargetRip);
        return false;
    }

    Logger::Log("{RED}WRITE UNMAPPED: unhandled fault at {WHT}0x%llx {GRY}(size=%d val=0x%llx RIP=0x%llx) — stopping emulation{RESET}\n",
        Addr, Size, Value, Rip);
    if (NotifyGdbUnhandledMemFault(Uc, Rip, 11 /*SIGSEGV*/))
        return false;
    uc_emu_stop(Uc);
    return false;
}
