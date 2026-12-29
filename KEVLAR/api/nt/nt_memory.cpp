#include "nt_memory_internal.h"
#include <algorithm>
#include <malloc.h>
#include <memory>

namespace NtMemoryInternal {

std::mutex VirtualAllocMutex;
std::unordered_map<uint64_t, std::unordered_map<uint64_t, ProcVAllocEntry>> ProcVmMap;
std::unordered_map<uint64_t, MdlAliasEntry> MdlAliasMap;
std::unordered_map<uintptr_t, uint64_t> HostPageToPhys;
std::unordered_map<uint64_t, uintptr_t> PhysPageToHost;
std::vector<void*> SyntheticPhysBlocks;
uint64_t NextPhysPageAddr = 0x100000000ULL;
uint64_t NextLowContigPhysAddr = 0x10000000ULL;
uint64_t NextPageTablePhysAddr = 0x04000000ULL;

void UnregisterPhysRangeLocked(void* HostBuf, uint64_t Size) {
    if (!HostBuf) return;
    uintptr_t Start = (uintptr_t)HostBuf & ~0xFFFULL;
    uint64_t AlignedSz = PAGE_ALIGN_UP(Size ? Size : 0x1000ULL);
    for (uint64_t Off = 0; Off < AlignedSz; Off += 0x1000ULL) {
        uintptr_t CurHost = Start + (uintptr_t)Off;
        auto It = HostPageToPhys.find(CurHost);
        if (It != HostPageToPhys.end()) {
            auto RevIt = PhysPageToHost.find(It->second);
            if (RevIt != PhysPageToHost.end() && RevIt->second == CurHost) {
                PhysPageToHost.erase(RevIt);
            }
            HostPageToPhys.erase(It);
        }
    }
}

} // namespace NtMemoryInternal

using namespace NtMemoryInternal;

static std::unordered_map<void*, int> PinnedBuffers;
static std::unordered_map<void*, uint64_t> PinnedBufferSizes;
static std::set<void*> DeferredFreeBuffers;
static uint64_t ActiveVmProcUc = 0;

static void FreeHostBufIfUnpinnedLocked(void* HostBuf, uint64_t Size = 0x1000ULL) {
    if (!HostBuf) return;
    PinnedBufferSizes[HostBuf] = Size ? Size : 0x1000ULL;
    auto PinIt = PinnedBuffers.find(HostBuf);
    if (PinIt != PinnedBuffers.end() && PinIt->second > 0) {
        DeferredFreeBuffers.insert(HostBuf);
        return;
    }
    UnregisterPhysRangeLocked(HostBuf, PinnedBufferSizes[HostBuf]);
    PinnedBufferSizes.erase(HostBuf);
    _aligned_free(HostBuf);
}

void* ProcessVmManager::ResolveProcessOrAliasVaToHostPtr(uint64_t Va) {
    if (!Va) return nullptr;
    const uint64_t CurOwner = GetCurrentProcessSpaceUc();
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto CheckOwner = [&](uint64_t Owner) -> void* {
        auto PIt = ProcVmMap.find(Owner);
        if (PIt == ProcVmMap.end()) return nullptr;
        for (const auto& [Base, E] : PIt->second) {
            (void)Base;
            if (E.HostBuf && (E.State & MEM_COMMIT) && Va >= E.Base && Va < E.Base + E.Size)
                return (uint8_t*)E.HostBuf + (Va - E.Base);
        }
        return nullptr;
    };
    if (void* P = CheckOwner(CurOwner)) return P;
    for (const auto& Kv : MdlAliasMap) {
        const auto& A = Kv.second;
        if (Va >= A.Base && Va < A.Base + A.Size) {
            if (!A.HostPages.empty()) {
                size_t Idx = (size_t)((Va - A.Base) >> 12);
                if (Idx < A.HostPages.size() && A.HostPages[Idx])
                    return (uint8_t*)A.HostPages[Idx] + (Va & 0xFFFULL);
            } else if (A.HostBuf) {
                return (uint8_t*)A.HostBuf + (Va - A.Base);
            }
        }
    }
    return nullptr;
}

static ULONG GetEntryProtectAtLocked(const ProcVAllocEntry& E, uint64_t Va, uint64_t* OutRunStart = nullptr, uint64_t* OutRunEnd = nullptr) {
    for (const auto& R : E.ProtRanges) {
        if (Va >= R.Start && Va < R.End) {
            if (OutRunStart) *OutRunStart = R.Start;
            if (OutRunEnd) *OutRunEnd = R.End;
            return R.Protect;
        }
    }
    if (OutRunStart) *OutRunStart = E.Base;
    if (OutRunEnd) *OutRunEnd = E.Base + E.Size;
    return E.Protect;
}

static void SetEntrySubRangeProtectLocked(ProcVAllocEntry& E, uint64_t Start, uint64_t End, ULONG NewProt) {
    if (Start < E.Base) Start = E.Base;
    if (End > E.Base + E.Size) End = E.Base + E.Size;
    if (Start >= End) return;
    if (E.ProtRanges.empty()) {
        E.ProtRanges.push_back({ E.Base, E.Base + E.Size, E.Protect });
    }
    std::vector<SubRangeProt> Next;
    Next.reserve(E.ProtRanges.size() + 2);
    for (const auto& R : E.ProtRanges) {
        if (R.End <= Start || R.Start >= End) {
            Next.push_back(R);
        } else {
            if (R.Start < Start) Next.push_back({ R.Start, Start, R.Protect });
            if (R.End > End) Next.push_back({ End, R.End, R.Protect });
        }
    }
    Next.push_back({ Start, End, NewProt });
    std::sort(Next.begin(), Next.end(), [](const SubRangeProt& A, const SubRangeProt& B) { return A.Start < B.Start; });
    std::vector<SubRangeProt> Merged;
    for (const auto& R : Next) {
        if (!Merged.empty() && Merged.back().End == R.Start && Merged.back().Protect == R.Protect) {
            Merged.back().End = R.End;
        } else {
            Merged.push_back(R);
        }
    }
    E.ProtRanges = std::move(Merged);
}

void ProcessVmManager::CollectProcessUserMappings(uint64_t OwnerProcUc, std::vector<GuestUserMappingSpan>& OutSpans) {
    OutSpans.clear();
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto PIt = ProcVmMap.find(OwnerProcUc);
    if (PIt != ProcVmMap.end()) {
        for (const auto& [Base, E] : PIt->second) {
            if (E.HostBuf && (E.State & MEM_COMMIT) && E.Size > 0) {
                if (E.ProtRanges.empty()) {
                    OutSpans.push_back({ Base, E.Size, NtProtectToUcPerms(E.Protect) });
                } else {
                    for (const auto& R : E.ProtRanges) {
                        OutSpans.push_back({ R.Start, R.End - R.Start, NtProtectToUcPerms(R.Protect) });
                    }
                }
            }
        }
    }
    for (const auto& [Base, A] : MdlAliasMap) {
        if (A.Size > 0) OutSpans.push_back({ A.Base, A.Size, UnicornMem::GetPageProtection(A.Base, UC_PROT_ALL) });
    }
}

void* ProcessVmManager::ResolveVaForProcessNoSelfRef(uint64_t OwnerProcUc, uint64_t PageVa, uint32_t& OutUcPerms) {
    PageVa &= ~0xFFFULL;
    OutUcPerms = UC_PROT_ALL;
    if (!PageVa || GuestPageTables::IsSelfRefVa(PageVa) || GuestPageTables::IsPfnDatabaseVa(PageVa)) return nullptr;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        if (PageVa < 0x0000800000000000ULL) {
            auto PIt = ProcVmMap.find(OwnerProcUc);
            if (PIt != ProcVmMap.end()) {
                for (const auto& [Base, E] : PIt->second) {
                    if (E.HostBuf && (E.State & MEM_COMMIT) && PageVa >= E.Base && PageVa < E.Base + E.Size) {
                        OutUcPerms = NtProtectToUcPerms(GetEntryProtectAtLocked(E, PageVa));
                        return (uint8_t*)E.HostBuf + (PageVa - E.Base);
                    }
                }
            }
        }
        for (const auto& [Base, A] : MdlAliasMap) {
            if (PageVa >= A.Base && PageVa < A.Base + A.Size) {
                OutUcPerms = UnicornMem::GetPageProtection(PageVa, UC_PROT_ALL);
                if (!A.HostPages.empty()) {
                    size_t Idx = (size_t)((PageVa - A.Base) >> 12);
                    return (Idx < A.HostPages.size()) ? A.HostPages[Idx] : nullptr;
                }
                return A.HostBuf ? ((uint8_t*)A.HostBuf + (PageVa - A.Base)) : nullptr;
            }
        }
    }
    {
        std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        for (const auto& R : UnicornEmu::MappedRegions) {
            if (R.HostPtr && PageVa >= R.UcBase && PageVa < R.UcBase + R.Size) {
                OutUcPerms = UnicornMem::GetPageProtection(PageVa, R.Perms ? R.Perms : UC_PROT_ALL);
                return (uint8_t*)R.HostPtr + (PageVa - R.UcBase);
            }
        }
    }
    if (void* P = UnicornMem::UcToHost(PageVa)) {
        OutUcPerms = UnicornMem::GetPageProtection(PageVa, UC_PROT_ALL);
        return P;
    }
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (Mod.Pe && PageVa >= Mod.UcBase && PageVa < Mod.UcBase + Mod.Size) {
            if (uint64_t HostBase = Mod.Pe->GetMappedImageBase()) {
                OutUcPerms = UnicornMem::GetPageProtection(PageVa, UC_PROT_ALL);
                return (uint8_t*)HostBase + (PageVa - Mod.UcBase);
            }
        }
    }
    return nullptr;
}

void ProcessVmManager::PinHostBuffer(void* HostBuf) {
    if (!HostBuf) return;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    PinnedBuffers[HostBuf]++;
}

void ProcessVmManager::UnpinHostBuffer(void* HostBuf) {
    if (!HostBuf) return;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = PinnedBuffers.find(HostBuf);
    if (It == PinnedBuffers.end()) return;
    It->second--;
    if (It->second <= 0) {
        PinnedBuffers.erase(It);
        if (DeferredFreeBuffers.count(HostBuf)) {
            DeferredFreeBuffers.erase(HostBuf);
            uint64_t Sz = PinnedBufferSizes.count(HostBuf) ? PinnedBufferSizes[HostBuf] : 0x1000ULL;
            UnregisterPhysRangeLocked(HostBuf, Sz);
            PinnedBufferSizes.erase(HostBuf);
            _aligned_free(HostBuf);
        }
    }
}

void ProcessVmManager::SwitchAddressSpace(uint64_t PrevProcUc, uint64_t TargetProcUc) {
    if (!PrevProcUc) PrevProcUc = GetCurrentProcessSpaceUc();
    if (!TargetProcUc) TargetProcUc = EPROCESS_BASE_UC;

    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    std::vector<GuestUserMappingSpan> DeferredProtSpans;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        if (PrevProcUc != TargetProcUc && Uc) {
            auto PrevIt = ProcVmMap.find(PrevProcUc);
            if (PrevIt != ProcVmMap.end()) {
                for (auto& Kv : PrevIt->second) {
                    if (Kv.second.MappedEngines.count(Uc) && Kv.second.Size > 0) {
                        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                        uc_mem_unmap(Uc, Kv.second.Base, Kv.second.Size);
                        Kv.second.MappedEngines.erase(Uc);
                    }
                }
            }
            auto TargetIt = ProcVmMap.find(TargetProcUc);
            if (TargetIt != ProcVmMap.end()) {
                for (auto& Kv : TargetIt->second) {
                    if (Kv.second.HostBuf && (Kv.second.State & MEM_COMMIT) && !Kv.second.MappedEngines.count(Uc)) {
                        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                        if (uc_mem_map_ptr(Uc, Kv.second.Base, Kv.second.Size,
                                NtProtectToUcPerms(Kv.second.Protect), Kv.second.HostBuf) == UC_ERR_OK) {
                            Kv.second.MappedEngines.insert(Uc);
                            for (const auto& R : Kv.second.ProtRanges) {
                                if (R.End > R.Start) {
                                    DeferredProtSpans.push_back({ R.Start, R.End - R.Start, NtProtectToUcPerms(R.Protect) });
                                }
                            }
                        }
                    }
                }
            }
        }
        if (Uc == UnicornEmu::PrimaryEngine) {
            ActiveVmProcUc = TargetProcUc;
        }
    }
    for (const auto& S : DeferredProtSpans) {
        UnicornMem::SetPageProtection(Uc, S.Base, S.Size, S.UcPerms);
    }

    if (auto* CurEth = UnicornThread::GetCurrentEthread()) {
        CurEth->Tcb.ApcState.Process = (_KPROCESS*)TargetProcUc;
        const uint64_t HomeProcUc = CurEth->Tcb.Process ? (uint64_t)CurEth->Tcb.Process : EPROCESS_BASE_UC;
        CurEth->Tcb.ApcStateIndex = (TargetProcUc != HomeProcUc) ? (CHAR)1 : (CHAR)0;
    }
    if (Uc == UnicornEmu::PrimaryEngine) {
        FakeKernelThread.Tcb.ApcState.Process = (_KPROCESS*)TargetProcUc;
        FakeKernelThread.Tcb.ApcStateIndex = (TargetProcUc != EPROCESS_BASE_UC) ? (CHAR)1 : (CHAR)0;
        if (auto* HostPrimaryEth = (_ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC)) {
            HostPrimaryEth->Tcb.ApcState.Process = (_KPROCESS*)TargetProcUc;
            HostPrimaryEth->Tcb.ApcStateIndex = (TargetProcUc != EPROCESS_BASE_UC) ? (CHAR)1 : (CHAR)0;
        }
    }
    if (Uc) {
        auto HostTarget = UcPtr((_EPROCESS*)TargetProcUc);
        uint64_t NewCr3 = (HostTarget && HostTarget->Pcb.DirectoryTableBase)
            ? HostTarget->Pcb.DirectoryTableBase
            : ((TargetProcUc == EPROCESS_BASE_UC) ? 0x1AD002ULL : 0x2AD000ULL);
        GuestPageTables::InvalidateEngineSelfRefMappings(Uc, true);
        uc_reg_write(Uc, UC_X86_REG_CR3, &NewCr3);
        GuestPageTables::EnsureHierarchyForProcess(NewCr3, TargetProcUc);
        GuestPageTables::ApplyCr3OverridesToEngine(Uc);
    }
}

void ProcessVmManager::MapActiveProcessVmToEngine(uc_engine* TargetUc, uint64_t OwnerProcUc) {
    if (!TargetUc || !OwnerProcUc) return;
    std::vector<GuestUserMappingSpan> DeferredProtSpans;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        auto It = ProcVmMap.find(OwnerProcUc);
        if (It == ProcVmMap.end()) return;
        for (auto& [Base, E] : It->second) {
            if (E.HostBuf && (E.State & MEM_COMMIT) && E.Size > 0 && !E.MappedEngines.count(TargetUc)) {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                if (uc_mem_map_ptr(TargetUc, E.Base, E.Size, NtProtectToUcPerms(E.Protect), E.HostBuf) == UC_ERR_OK) {
                    E.MappedEngines.insert(TargetUc);
                    for (const auto& R : E.ProtRanges) {
                        if (R.End > R.Start) {
                            DeferredProtSpans.push_back({ R.Start, R.End - R.Start, NtProtectToUcPerms(R.Protect) });
                        }
                    }
                }
            }
        }
    }
    for (const auto& S : DeferredProtSpans) {
        UnicornMem::SetPageProtection(TargetUc, S.Base, S.Size, S.UcPerms);
    }
}

void ProcessVmManager::DetachEngine(uc_engine* TargetUc) {
    if (!TargetUc) return;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    for (auto& [Owner, VMap] : ProcVmMap) {
        (void)Owner;
        for (auto& [Base, E] : VMap) {
            (void)Base;
            E.MappedEngines.erase(TargetUc);
        }
    }
}

bool ProcessVmManager::QueryVirtualMemory(HANDLE ProcessHandle, uint64_t BaseAddr, PMEMORY_BASIC_INFORMATION OutMbi) {
    if (!OutMbi)
        return false;
    uint64_t OwnerUc = ResolveProcessHandleToUc(ProcessHandle);
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = ProcVmMap.find(OwnerUc);
    if (It == ProcVmMap.end())
        return false;
    for (const auto& Kv : It->second) {
        if (BaseAddr >= Kv.second.Base && BaseAddr < Kv.second.Base + Kv.second.Size) {
            uint64_t PageBase = BaseAddr & ~0xFFFULL;
            uint64_t RunStart = Kv.second.Base, RunEnd = Kv.second.Base + Kv.second.Size;
            ULONG PageProt = GetEntryProtectAtLocked(Kv.second, PageBase, &RunStart, &RunEnd);
            memset(OutMbi, 0, sizeof(MEMORY_BASIC_INFORMATION));
            OutMbi->BaseAddress = (PVOID)PageBase;
            OutMbi->AllocationBase = (PVOID)Kv.second.Base;
            OutMbi->AllocationProtect = Kv.second.Protect;
            OutMbi->RegionSize = (RunEnd > PageBase) ? (RunEnd - PageBase) : 0x1000ULL;
            OutMbi->State = Kv.second.State;
            OutMbi->Protect = (Kv.second.State & MEM_COMMIT) ? PageProt : PAGE_NOACCESS;
            OutMbi->Type = Kv.second.MemType ? Kv.second.MemType : MEM_PRIVATE;
            return true;
        }
    }
    return false;
}

bool ProcessVmManager::QueryMappedFilename(HANDLE ProcessHandle, uint64_t BaseAddr, std::wstring& OutPath) {
    OutPath.clear();
    uint64_t OwnerUc = ResolveProcessHandleToUc(ProcessHandle);
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto It = ProcVmMap.find(OwnerUc);
    if (It == ProcVmMap.end()) return false;
    for (const auto& Kv : It->second) {
        if (BaseAddr >= Kv.second.Base && BaseAddr < Kv.second.Base + Kv.second.Size && !Kv.second.ImagePath.empty()) {
            OutPath = Kv.second.ImagePath;
            return true;
        }
    }
    return false;
}

void ProcessVmManager::RegisterExternalView(uint64_t OwnerProcUc, uint64_t BaseVa, uint64_t Size, void* HostBuf, ULONG Protect, ULONG MemType, const std::wstring& ImagePath, uc_engine* MappedUc) {
    if (!BaseVa || !Size) return;
    if (!OwnerProcUc) OwnerProcUc = GetCurrentProcessSpaceUc();
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    ProcVAllocEntry E{};
    E.Base = BaseVa;
    E.Size = Size;
    E.HostBuf = HostBuf;
    E.State = MEM_COMMIT;
    E.Protect = Protect ? Protect : PAGE_READWRITE;
    E.MemType = MemType ? MemType : MEM_MAPPED;
    E.ImagePath = ImagePath;
    E.ExternalBacking = true;
    E.ProtRanges.push_back({ BaseVa, BaseVa + Size, E.Protect });
    if (MappedUc) E.MappedEngines.insert(MappedUc);
    ProcVmMap[OwnerProcUc][BaseVa] = std::move(E);
}

void ProcessVmManager::UnregisterExternalView(uint64_t OwnerProcUc, uint64_t BaseVa) {
    if (!BaseVa) return;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    auto DropFromOwner = [&](uint64_t Owner) -> bool {
        auto PIt = ProcVmMap.find(Owner);
        if (PIt == ProcVmMap.end()) return false;
        auto It = PIt->second.find(BaseVa & ~0xFFFULL);
        if (It != PIt->second.end() && It->second.ExternalBacking) {
            PIt->second.erase(It);
            return true;
        }
        return false;
    };
    if (OwnerProcUc && DropFromOwner(OwnerProcUc)) return;
    if (DropFromOwner(GetCurrentProcessSpaceUc())) return;
    for (auto& [Owner, VMap] : ProcVmMap) {
        (void)Owner;
        auto It = VMap.find(BaseVa & ~0xFFFULL);
        if (It != VMap.end() && It->second.ExternalBacking) {
            VMap.erase(It);
            return;
        }
    }
}

static bool HasProcVmSpanOverlap(uint64_t OwnerUc, uint64_t Start, uint64_t End, ProcVAllocEntry** OutFirstOverlap = nullptr) {
    if (OutFirstOverlap) *OutFirstOverlap = nullptr;
    auto PIt = ProcVmMap.find(OwnerUc);
    if (PIt == ProcVmMap.end()) return false;
    for (auto& Kv : PIt->second) {
        uint64_t EStart = Kv.second.Base;
        uint64_t EEnd = EStart + Kv.second.Size;
        if (Start < EEnd && End > EStart) {
            if (OutFirstOverlap) *OutFirstOverlap = &Kv.second;
            return true;
        }
    }
    return false;
}

uint64_t ProcessVmManager::ReserveCrossProcessVa(uint64_t OwnerProcUc, uint64_t AlignedSize) {
    if (AlignedSize == 0) return 0;
    if (!OwnerProcUc) OwnerProcUc = GetCurrentProcessSpaceUc();
    // Strict lock order: PoolLock -> VirtualAllocMutex
    std::unique_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    uint64_t Cand = UnicornMem::NextUsermodeAddr;
    while (Cand + AlignedSize > Cand && Cand + AlignedSize < 0x7FFFFFFEFFFFULL) {
        if (Cand < 0x7FFF0000ULL && Cand + AlignedSize > 0x7FFE0000ULL) {
            Cand = 0x7FFF0000ULL;
            continue;
        }
        uint64_t CandEnd = Cand + AlignedSize;
        uint64_t NextJump = CandEnd;
        bool Conflict = false;
        for (const auto& [ABase, AInfo] : UnicornMem::Allocations) {
            uint64_t AEnd = ABase + PAGE_ALIGN_UP(AInfo.Size ? AInfo.Size : 0x1000ULL);
            if (Cand < AEnd && CandEnd > ABase) {
                Conflict = true;
                if (AEnd > NextJump) NextJump = AEnd;
                break;
            }
        }
        ProcVAllocEntry* Overlap = nullptr;
        if (!Conflict && HasProcVmSpanOverlap(OwnerProcUc, Cand, CandEnd, &Overlap) && Overlap) {
            Conflict = true;
            uint64_t OEnd = Overlap->Base + Overlap->Size;
            if (OEnd > NextJump) NextJump = OEnd;
        }
        if (!Conflict) {
            UnicornMem::NextUsermodeAddr = CandEnd;
            return Cand;
        }
        Cand = PAGE_ALIGN_UP(NextJump);
    }
    return 0;
}

static bool LookupProcVmEntry(uint64_t OwnerUc, uint64_t Addr, ProcVAllocEntry*& OutEntry) {
    auto PIt = ProcVmMap.find(OwnerUc);
    if (PIt == ProcVmMap.end()) return false;
    for (auto& Kv : PIt->second) {
        if (Addr >= Kv.second.Base && Addr < Kv.second.Base + Kv.second.Size) { OutEntry = &Kv.second; return true; }
    }
    return false;
}

NTSTATUS h_ZwProtectVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize,
    ULONG NewProtect, PULONG OldProtect)
{
    auto HostBase = UcPtr(BaseAddress);
    auto HostSize = UcPtr(RegionSize);
    auto HostOld = UcPtr(OldProtect);
    uint64_t Addr = HostBase ? (uint64_t)*HostBase : 0;
    uint64_t Size = HostSize ? *HostSize : 0;
    Logger::Log("{BLU}\tZwProtectVirtualMemory: handle=%p base=0x%llx size=0x%llx protect=%08x{RESET}\n",
        ProcessHandle, Addr, Size, NewProtect);
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint32_t UcPerms = NtProtectToUcPerms(NewProtect);
    uint64_t PageBase = Addr & ~0xFFFULL;
    uint64_t PageSpan = PAGE_ALIGN_UP((Addr - PageBase) + (Size ? Size : 0x1000ULL));
    if (PageSpan == 0) PageSpan = 0x1000ULL;

    uint64_t CurUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    bool MatchedProcVm = false;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        ProcVAllocEntry* Entry = nullptr;
        if (Addr && LookupProcVmEntry(OwnerUc, Addr, Entry)) {
            uint64_t EntryEnd = Entry->Base + Entry->Size;
            if (PageBase < Entry->Base) PageBase = Entry->Base;
            if (PageBase + PageSpan > EntryEnd) PageSpan = EntryEnd - PageBase;
            if (HostOld) *HostOld = GetEntryProtectAtLocked(*Entry, PageBase);
            SetEntrySubRangeProtectLocked(*Entry, PageBase, PageBase + PageSpan, NewProtect);
            MatchedProcVm = true;
        }
    }
    if (MatchedProcVm) {
        if (HostBase) *HostBase = (PVOID)PageBase;
        if (HostSize) *HostSize = PageSpan;
        if (OwnerUc == CurUc) UnicornMem::SetPageProtection(Uc, PageBase, PageSpan, UcPerms);
        else GuestPageTables::NotifyVaRangeChanged(PageBase, PageBase + PageSpan);
        return STATUS_SUCCESS;
    }
    if (Addr && UnicornMem::IsTracked(Addr)) {
        if (HostOld) {
            uint32_t CurP = UnicornMem::GetPageProtection(PageBase, UC_PROT_ALL);
            ULONG OldWin = PAGE_EXECUTE_READWRITE;
            if (CurP == UC_PROT_NONE) OldWin = PAGE_NOACCESS;
            else if (CurP == UC_PROT_READ) OldWin = PAGE_READONLY;
            else if (CurP == (UC_PROT_READ | UC_PROT_WRITE)) OldWin = PAGE_READWRITE;
            else if (CurP == (UC_PROT_READ | UC_PROT_EXEC)) OldWin = PAGE_EXECUTE_READ;
            *HostOld = OldWin;
        }
        if (HostBase) *HostBase = (PVOID)PageBase;
        if (HostSize) *HostSize = PageSpan;
        UnicornMem::SetPageProtection(Uc, PageBase, PageSpan, UcPerms);
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0xC0000141; // STATUS_INVALID_ADDRESS (never mutate host KEVLAR.exe memory)
}

static bool ReadGuestU64Safe(uc_engine* Uc, uint64_t GuestAddr, uint64_t& OutVal) {
    if (!GuestAddr) return false;
    if (auto* Host = (const uint64_t*)UnicornMem::UcToHost(GuestAddr)) { OutVal = *Host; return true; }
    return Uc && uc_mem_read(Uc, GuestAddr, &OutVal, sizeof(OutVal)) == UC_ERR_OK;
}

static bool WriteGuestU64Safe(uc_engine* Uc, uint64_t GuestAddr, uint64_t Val) {
    if (!GuestAddr) return false;
    if (auto* Host = (uint64_t*)UnicornMem::UcToHost(GuestAddr)) { *Host = Val; return true; }
    return Uc && uc_mem_write(Uc, GuestAddr, &Val, sizeof(Val)) == UC_ERR_OK;
}

NTSTATUS h_ZwAllocateVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t ZeroBits,
    uint64_t* RegionSize, ULONG AllocationType, ULONG Protect)
{
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t ReqBase = 0, ReqSize = 0;
    if (!ReadGuestU64Safe(Uc, (uint64_t)BaseAddress, ReqBase) ||
        !ReadGuestU64Safe(Uc, (uint64_t)RegionSize, ReqSize)) {
        Logger::Log("{RED}\tZwAllocateVirtualMemory: invalid BaseAddress/RegionSize (handle=%p){RESET}\n", ProcessHandle);
        return STATUS_INVALID_PARAMETER;
    }
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    uint64_t CurUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    Logger::Log("{BLU}\tZwAllocateVirtualMemory: handle=%p (proc=0x%llx) req_base=0x%llx size=0x%llx zero_bits=%llu type=%08x protect=%08x{RESET}\n",
        ProcessHandle, OwnerUc, ReqBase, ReqSize, ZeroBits, AllocationType, Protect);
    if (ReqSize == 0 || ReqSize > 0x20000000ULL) return STATUS_INVALID_PARAMETER;
    constexpr ULONG kAllowedAllocTypes = MEM_COMMIT | MEM_RESERVE | MEM_RESET | MEM_TOP_DOWN | MEM_WRITE_WATCH | MEM_PHYSICAL | MEM_LARGE_PAGES | MEM_RESET_UNDO;
    if ((AllocationType & (MEM_COMMIT | MEM_RESERVE)) == 0 || (AllocationType & ~kAllowedAllocTypes) != 0)
        return STATUS_INVALID_PARAMETER;

    uint64_t AlignedSize = PAGE_ALIGN_UP(ReqSize);
    bool DoCommit = (AllocationType & MEM_COMMIT) != 0;

    uint32_t DeferredSetPerms = 0;
    auto CreateAndStoreProcEntryLocked = [&](uint64_t TargetBase, NTSTATUS MapFailSt, uint64_t& OutBase, uint64_t& OutSize, bool& OutWrote) -> NTSTATUS {
        ProcVAllocEntry NewEntry{};
        NewEntry.Base = TargetBase; NewEntry.Size = AlignedSize;
        NewEntry.State = DoCommit ? MEM_COMMIT : MEM_RESERVE; NewEntry.Protect = Protect;
        NewEntry.MemType = MEM_PRIVATE;
        NewEntry.ProtRanges.push_back({ TargetBase, TargetBase + AlignedSize, Protect });
        if (DoCommit) {
            NewEntry.HostBuf = _aligned_malloc(AlignedSize, 0x1000);
            if (!NewEntry.HostBuf) return STATUS_NO_MEMORY;
            memset(NewEntry.HostBuf, 0, AlignedSize);
            if (OwnerUc == CurUc && Uc) {
                uint32_t Perms = NtProtectToUcPerms(Protect);
                {
                    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                    if (uc_mem_map_ptr(Uc, TargetBase, AlignedSize, Perms, NewEntry.HostBuf) != UC_ERR_OK) { _aligned_free(NewEntry.HostBuf); return MapFailSt; }
                }
                NewEntry.MappedEngines.insert(Uc);
                DeferredSetPerms = Perms;
            }
        }
        ProcVmMap[OwnerUc][TargetBase] = std::move(NewEntry);
        OutBase = TargetBase;
        OutSize = AlignedSize;
        OutWrote = true;
        return STATUS_SUCCESS;
    };

    if (ReqBase != 0) {
        uint64_t AlignedBase = ReqBase & ~0xFFFULL;
        if (AlignedBase >= 0x7FFFFFFEFFFFULL || AlignedBase + AlignedSize < AlignedBase || AlignedBase + AlignedSize > 0x7FFFFFFEFFFFULL)
            return STATUS_INVALID_PARAMETER;
        uint64_t ReqEnd = AlignedBase + AlignedSize;
        NTSTATUS St = STATUS_SUCCESS;
        uint64_t NotifBase = AlignedBase, NotifSz = AlignedSize;
        uint64_t WriteBase = 0, WriteSize = 0;
        bool ShouldWriteOut = false;
        {
            std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
            ProcVAllocEntry* Overlap = nullptr;
            if (HasProcVmSpanOverlap(OwnerUc, AlignedBase, ReqEnd, &Overlap) && Overlap) {
                bool Contained = (AlignedBase >= Overlap->Base && ReqEnd <= Overlap->Base + Overlap->Size);
                if (!Contained || ((AllocationType & MEM_RESERVE) != 0 && !DoCommit)) {
                    return (NTSTATUS)0xC0000018L; // STATUS_CONFLICTING_ADDRESSES
                }
                if (DoCommit && !Overlap->HostBuf) {
                    Overlap->HostBuf = _aligned_malloc(Overlap->Size, 0x1000);
                    if (!Overlap->HostBuf) return STATUS_NO_MEMORY;
                    memset(Overlap->HostBuf, 0, Overlap->Size);
                    Overlap->State = MEM_COMMIT;
                    Overlap->Protect = Protect;
                    Overlap->ProtRanges.assign(1, { Overlap->Base, Overlap->Base + Overlap->Size, Protect });
                    if (OwnerUc == CurUc && Uc) {
                        uint32_t Perms = NtProtectToUcPerms(Protect);
                        { std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock); uc_mem_map_ptr(Uc, Overlap->Base, Overlap->Size, Perms, Overlap->HostBuf); }
                        Overlap->MappedEngines.insert(Uc);
                        DeferredSetPerms = Perms;
                    }
                }
                NotifBase = Overlap->Base; NotifSz = Overlap->Size;
                WriteBase = Overlap->Base; WriteSize = Overlap->Size;
                ShouldWriteOut = true;
            } else {
                St = CreateAndStoreProcEntryLocked(AlignedBase, STATUS_CONFLICTING_ADDRESSES, WriteBase, WriteSize, ShouldWriteOut);
            }
        }
        if (ShouldWriteOut) {
            WriteGuestU64Safe(Uc, (uint64_t)BaseAddress, WriteBase);
            WriteGuestU64Safe(Uc, (uint64_t)RegionSize, WriteSize);
        }
        if (St >= 0 && DoCommit && NotifSz > 0) {
            if (DeferredSetPerms) UnicornMem::SetPageProtection(Uc, NotifBase, NotifSz, DeferredSetPerms);
            else GuestPageTables::NotifyVaRangeChanged(NotifBase, NotifBase + NotifSz);
        }
        return St;
    }

    uint64_t AutoBase = 0;
    {
        std::shared_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
        AutoBase = UnicornMem::NextUsermodeAddr;
    }
    while (AutoBase + AlignedSize > AutoBase && AutoBase + AlignedSize < 0x7FFFFFFEFFFFULL) {
        if (AutoBase < 0x7FFF0000ULL && AutoBase + AlignedSize > 0x7FFE0000ULL) { AutoBase = 0x7FFF0000ULL; continue; }
        NTSTATUS St = STATUS_NO_MEMORY;
        bool Picked = false;
        uint64_t NextJump = AutoBase + AlignedSize;
        uint64_t WriteBase = 0, WriteSize = 0;
        bool ShouldWriteOut = false;
        {
            // Strict lock order: PoolLock -> VirtualAllocMutex -> UcMapLock.
            // No guest memory lookups (UcToHost / WriteGuestU64Safe) allowed while holding PoolLock!
            std::unique_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
            std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
            if (UnicornMem::NextUsermodeAddr > AutoBase) {
                AutoBase = UnicornMem::NextUsermodeAddr;
                if (AutoBase < 0x7FFF0000ULL && AutoBase + AlignedSize > 0x7FFE0000ULL) {
                    AutoBase = 0x7FFF0000ULL;
                    continue;
                }
            }
            uint64_t CandEnd = AutoBase + AlignedSize;
            ProcVAllocEntry* Overlap = nullptr;
            bool AllocOverlap = false;
            for (const auto& [ABase, AInfo] : UnicornMem::Allocations) {
                uint64_t AEnd = ABase + PAGE_ALIGN_UP(AInfo.Size ? AInfo.Size : 0x1000ULL);
                if (AutoBase < AEnd && CandEnd > ABase) {
                    AllocOverlap = true;
                    if (AEnd > NextJump) NextJump = AEnd;
                    break;
                }
            }
            if (HasProcVmSpanOverlap(OwnerUc, AutoBase, CandEnd, &Overlap) && Overlap) {
                uint64_t OEnd = Overlap->Base + Overlap->Size;
                if (OEnd > NextJump) NextJump = OEnd;
            } else if (!AllocOverlap) {
                UnicornMem::NextUsermodeAddr = CandEnd;
                St = CreateAndStoreProcEntryLocked(AutoBase, STATUS_NO_MEMORY, WriteBase, WriteSize, ShouldWriteOut);
                Picked = true;
            }
        }
        if (Picked) {
            if (ShouldWriteOut) {
                WriteGuestU64Safe(Uc, (uint64_t)BaseAddress, WriteBase);
                WriteGuestU64Safe(Uc, (uint64_t)RegionSize, WriteSize);
            }
            if (St >= 0 && DoCommit && AlignedSize > 0) {
                if (DeferredSetPerms) UnicornMem::SetPageProtection(Uc, AutoBase, AlignedSize, DeferredSetPerms);
                else GuestPageTables::NotifyVaRangeChanged(AutoBase, AutoBase + AlignedSize);
            }
            return St;
        }
        AutoBase = PAGE_ALIGN_UP(NextJump);
    }
    return STATUS_NO_MEMORY;
}

NTSTATUS h_ZwFreeVirtualMemory(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG FreeType)
{
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t Addr = 0;
    if (!ReadGuestU64Safe(Uc, (uint64_t)BaseAddress, Addr)) return STATUS_INVALID_PARAMETER;
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    uint64_t CurUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    Logger::Log("{BLU}\tZwFreeVirtualMemory: handle=%p (proc=0x%llx) base=0x%llx type=%08x{RESET}\n",
        ProcessHandle, OwnerUc, Addr, FreeType);

    if ((FreeType & (MEM_RELEASE | MEM_DECOMMIT)) == 0)
        return STATUS_INVALID_PARAMETER;

    uint64_t ClearBase = 0, ClearSize = 0;
    uint64_t WriteSize = 0;
    bool FoundEntry = false;
    {
        std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
        auto PIt = ProcVmMap.find(OwnerUc);
        if (PIt != ProcVmMap.end()) {
            uint64_t MatchKey = 0;
            for (const auto& Kv : PIt->second) {
                if (Addr >= Kv.second.Base && Addr < Kv.second.Base + Kv.second.Size) {
                    MatchKey = Kv.first;
                    FoundEntry = true;
                    break;
                }
            }
            if (FoundEntry) {
                auto& Entry = PIt->second[MatchKey];
                ClearBase = Entry.Base;
                ClearSize = Entry.Size;
                WriteSize = Entry.Size;
                if (OwnerUc == CurUc && Uc && Entry.MappedEngines.count(Uc)) {
                    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                    uc_mem_unmap(Uc, Entry.Base, Entry.Size);
                    Entry.MappedEngines.erase(Uc);
                }
                if (FreeType & MEM_RELEASE) {
                    if (!Entry.ExternalBacking) FreeHostBufIfUnpinnedLocked(Entry.HostBuf, ClearSize);
                    PIt->second.erase(MatchKey);
                } else if (FreeType & MEM_DECOMMIT) {
                    if (!Entry.ExternalBacking) FreeHostBufIfUnpinnedLocked(Entry.HostBuf, ClearSize);
                    Entry.HostBuf = nullptr;
                    Entry.State = MEM_RESERVE;
                }
            }
        }
    }
    if (!FoundEntry) {
        return (NTSTATUS)0xC00000A0L; // STATUS_MEMORY_NOT_ALLOCATED
    }
    WriteGuestU64Safe(Uc, (uint64_t)RegionSize, WriteSize);
    if (OwnerUc == CurUc && ClearSize > 0) UnicornMem::ClearPageProtection(ClearBase, ClearSize);
    else if (ClearSize > 0) GuestPageTables::NotifyVaRangeChanged(ClearBase, ClearBase + ClearSize);
    return STATUS_SUCCESS;
}

void ProcessVmManager::GetAllocatedPhysRanges(uint64_t& OutLowEnd, uint64_t& OutHighEnd) {
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    OutLowEnd = NextLowContigPhysAddr;
    OutHighEnd = NextPhysPageAddr;
}

void* ProcessVmManager::ResolveProcessVaRange(uint64_t OwnerUc, uint64_t Addr, uint64_t ReqSize) {
    if (!Addr) return nullptr;
    std::lock_guard<std::mutex> Lock(VirtualAllocMutex);
    ProcVAllocEntry* Entry = nullptr;
    if (LookupProcVmEntry(OwnerUc, Addr, Entry) && Entry->HostBuf && (Entry->State & MEM_COMMIT)) {
        uint64_t Off = Addr - Entry->Base;
        if (Off < Entry->Size && ReqSize <= (Entry->Size - Off)) {
            return static_cast<uint8_t*>(Entry->HostBuf) + Off;
        }
    }
    return nullptr;
}

NTSTATUS h_ZwLockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType) {
    (void)BaseAddress; (void)RegionSize; (void)MapType;
    Logger::Log("{BLU}\tZwLockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return 0;
}

NTSTATUS h_ZwUnlockVirtualMemory(HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize, ULONG MapType) {
    (void)BaseAddress; (void)RegionSize; (void)MapType;
    Logger::Log("{BLU}\tZwUnlockVirtualMemory: handle=%p{RESET}\n", ProcessHandle);
    return 0;
}

NTSTATUS h_ZwFlushInstructionCache(HANDLE ProcessHandle, void* BaseAddress, uint64_t Length) {
    (void)Length;
    Logger::Log("{BLU}\tZwFlushInstructionCache: handle=%p base=%p{RESET}\n", ProcessHandle, BaseAddress);
    return 0;
}

NTSTATUS h_NtAllocateVirtualMemoryEx(
    HANDLE ProcessHandle, PVOID* BaseAddress, uint64_t* RegionSize,
    ULONG AllocationType, ULONG PageProtection, PVOID ExtendedParameters, ULONG ExtendedParameterCount)
{
    Logger::Log("{BLU}\tNtAllocateVirtualMemoryEx: handle=%p base=%p size=%p type=%08x protect=%08x ext=%p count=%u{RESET}\n",
        ProcessHandle, BaseAddress, RegionSize, AllocationType, PageProtection, ExtendedParameters, ExtendedParameterCount);
    return h_ZwAllocateVirtualMemory(ProcessHandle, BaseAddress, 0, RegionSize, AllocationType, PageProtection);
}

NTSTATUS h_ZwReadVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, void* Buffer,
    uint64_t BufferSize, uint64_t* NumberOfBytesRead)
{
    auto HostRead = UcPtr(NumberOfBytesRead);
    if (HostRead) *HostRead = 0;
    Logger::Log("{BLU}\tZwReadVirtualMemory: handle=%p base=%p size=%llu{RESET}\n",
        ProcessHandle, BaseAddress, BufferSize);
    if (!Buffer || !BaseAddress)
        return STATUS_ACCESS_VIOLATION;
    if (BufferSize == 0)
        return STATUS_SUCCESS;

    const uint64_t CallerOwner = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    std::vector<uint8_t> Tmp((size_t)BufferSize, 0);

    bool ReadOk = false;
    if (void* ProcSrc = ProcessVmManager::ResolveProcessVaRange(OwnerUc, (uint64_t)BaseAddress, BufferSize)) {
        memcpy(Tmp.data(), ProcSrc, (size_t)BufferSize);
        ReadOk = true;
    } else if (((uint64_t)BaseAddress >= 0xFFFF800000000000ULL) || (OwnerUc == CallerOwner)) {
        ReadOk = UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress, Tmp.data(), (size_t)BufferSize);
    }
    if (!ReadOk)
        return (NTSTATUS)0x8000000D; // STATUS_PARTIAL_COPY (never read host KEVLAR.exe memory)

    if (void* ProcDst = ProcessVmManager::ResolveProcessVaRange(CallerOwner, (uint64_t)Buffer, BufferSize)) {
        memcpy(ProcDst, Tmp.data(), (size_t)BufferSize);
    } else if (!UnicornMem::WriteGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)Buffer, Tmp.data(), (size_t)BufferSize)) {
        return STATUS_ACCESS_VIOLATION;
    }
    if (HostRead) *HostRead = BufferSize;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwWriteVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, void* Buffer,
    uint64_t BufferSize, uint64_t* NumberOfBytesWritten)
{
    auto HostWritten = UcPtr(NumberOfBytesWritten);
    if (HostWritten) *HostWritten = 0;
    Logger::Log("{BLU}\tZwWriteVirtualMemory: handle=%p base=%p size=%llu{RESET}\n",
        ProcessHandle, BaseAddress, BufferSize);
    if (!Buffer || !BaseAddress)
        return STATUS_ACCESS_VIOLATION;
    if (BufferSize == 0)
        return STATUS_SUCCESS;

    const uint64_t CallerOwner = ProcessVmManager::GetCurrentProcessSpaceUc();
    uint64_t OwnerUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    std::vector<uint8_t> Tmp((size_t)BufferSize, 0);

    if (void* ProcSrc = ProcessVmManager::ResolveProcessVaRange(CallerOwner, (uint64_t)Buffer, BufferSize)) {
        memcpy(Tmp.data(), ProcSrc, (size_t)BufferSize);
    } else if (!UnicornMem::ReadGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)Buffer, Tmp.data(), (size_t)BufferSize)) {
        return STATUS_ACCESS_VIOLATION;
    }

    if (void* ProcDst = ProcessVmManager::ResolveProcessVaRange(OwnerUc, (uint64_t)BaseAddress, BufferSize)) {
        memcpy(ProcDst, Tmp.data(), (size_t)BufferSize);
        if (HostWritten) *HostWritten = BufferSize;
        return STATUS_SUCCESS;
    }
    const bool AllowCallerSpaceFallback = ((uint64_t)BaseAddress >= 0xFFFF800000000000ULL) || (OwnerUc == CallerOwner);
    if (AllowCallerSpaceFallback &&
        UnicornMem::WriteGuestBytes(UnicornThread::GetCurrentEngine(), (uint64_t)BaseAddress, Tmp.data(), (size_t)BufferSize)) {
        if (HostWritten) *HostWritten = BufferSize;
        return STATUS_SUCCESS;
    }
    return (NTSTATUS)0x8000000D; // STATUS_PARTIAL_COPY (never overwrite host KEVLAR.exe memory)
}

uint64_t ReadBackingFileBytes(HANDLE BackingFile, void* Dst, uint64_t MaxBytes) {
    if (!BackingFile || BackingFile == INVALID_HANDLE_VALUE || !Dst || MaxBytes == 0)
        return 0;
    if ((uint64_t)(uintptr_t)BackingFile >= 0xFFFF000000000000ULL)
        return 0;

    auto ReadSequential = [&](HANDLE H, bool UseOverlapped) -> uint64_t {
        uint64_t Total = 0;
        while (Total < MaxBytes) {
            DWORD Chunk = (DWORD)((MaxBytes - Total > 0x4000000ULL) ? 0x4000000ULL : (MaxBytes - Total));
            DWORD Got = 0;
            OVERLAPPED Ov = {};
            Ov.Offset = (DWORD)(Total & 0xFFFFFFFFULL);
            Ov.OffsetHigh = (DWORD)(Total >> 32);
            if (!ReadFile(H, (uint8_t*)Dst + Total, Chunk, &Got, UseOverlapped ? &Ov : nullptr) || Got == 0)
                break;
            Total += Got;
            if (Got < Chunk)
                break;
        }
        return Total;
    };

    uint64_t Total = ReadSequential(BackingFile, true);
    if (Total > 0) return Total;

    wchar_t PathBuf[1024] = {};
    DWORD Len = GetFinalPathNameByHandleW(BackingFile, PathBuf, 1020, 0);
    if (Len > 0 && Len < 1020) {
        HANDLE TempH = CreateFileW(
            PathBuf, GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (TempH != INVALID_HANDLE_VALUE) {
            Total = ReadSequential(TempH, false);
            CloseHandle(TempH);
        }
    }
    return Total;
}
