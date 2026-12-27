#pragma once

#include "nt_memory.h"
#include "api/mm/mm_pool.h"
#include "api/ps/ps_process.h"
#include "core/memory/guest_page_tables.h"
#include <PEMapper/pefile.h>
#include <mutex>
#include <set>
#include <unordered_map>
#include <vector>

namespace NtMemoryInternal {

struct SubRangeProt {
    uint64_t Start = 0;
    uint64_t End = 0;
    ULONG Protect = PAGE_NOACCESS;
};

struct ProcVAllocEntry {
    uint64_t Base = 0;
    uint64_t Size = 0;
    void* HostBuf = nullptr;
    ULONG State = 0;
    ULONG Protect = PAGE_NOACCESS;
    ULONG MemType = MEM_PRIVATE;
    std::wstring ImagePath;
    bool ExternalBacking = false;
    std::vector<SubRangeProt> ProtRanges;
    std::set<uc_engine*> MappedEngines;
};

struct MdlAliasEntry {
    uint64_t Base = 0;
    uint64_t Size = 0;
    void* HostBuf = nullptr;
    std::vector<void*> HostPages;
};

extern std::mutex VirtualAllocMutex;
extern std::unordered_map<uint64_t, std::unordered_map<uint64_t, ProcVAllocEntry>> ProcVmMap;
extern std::unordered_map<uint64_t, MdlAliasEntry> MdlAliasMap;
extern std::unordered_map<uintptr_t, uint64_t> HostPageToPhys;
extern std::unordered_map<uint64_t, uintptr_t> PhysPageToHost;
extern std::vector<void*> SyntheticPhysBlocks;
extern uint64_t NextPhysPageAddr;
extern uint64_t NextLowContigPhysAddr;
extern uint64_t NextPageTablePhysAddr;

void UnregisterPhysRangeLocked(void* HostBuf, uint64_t Size);

} // namespace NtMemoryInternal
