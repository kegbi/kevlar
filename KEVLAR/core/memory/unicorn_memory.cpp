#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exec/unicorn_engine.h"
#include "core/process/unicorn_threading.h"
#include "api/nt/nt_memory.h"
#include <Logger/Logger.h>
#include <malloc.h>
#include <algorithm>
#include <unordered_set>
#include <vector>

namespace UnicornMem {
    uint64_t NextPoolAddr = 0xFFFFB00000000000ULL;
    uint64_t NextUsermodeAddr = USERMODE_MAPPING_BASE;
    std::map<uint64_t, AllocInfo> Allocations;
    std::unordered_map<void*, uint64_t> HostToUcMap;
    std::shared_mutex PoolLock;
    static std::vector<void*> OwnedSharedSlabs;
    struct PoolArenaState {
        uint64_t Base = 0;
        uint64_t Cursor = 0;
        uint64_t End = 0;
        uint8_t* Host = nullptr;
        bool MappedInPrimary = false;
    };
    static PoolArenaState gPoolArena;
    struct LiveArenaSlab {
        uint64_t Base = 0;
        uint64_t End = 0;
        uint8_t* Host = nullptr;
    };
    static std::vector<LiveArenaSlab> gLivePoolArenas;
    static constexpr uint64_t kPoolArenaSize = 4ULL * 1024ULL * 1024ULL;
    static constexpr uint64_t kPoolArenaMaxAlloc = 256ULL * 1024ULL;

    namespace {
        std::atomic<uint64_t> gAllocEpoch{ 1 };
        std::atomic<uint64_t> gQuarantineCount{ 0 };

        inline void BumpAllocEpoch() {
            gAllocEpoch.fetch_add(1, std::memory_order_release);
        }

        struct TlsAllocCacheEntry {
            uint64_t Base = 0;
            uint64_t End = 0;
            void* Host = nullptr;
        };
        static constexpr size_t kTlsAllocCacheSize = 8;
        thread_local uint64_t tAllocCacheEpoch = 0;
        thread_local size_t tAllocCacheNext = 0;
        thread_local TlsAllocCacheEntry tAllocCache[kTlsAllocCacheSize] = {};

        inline bool TlsAllocCacheLookup(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize) {
            const uint64_t CurEpoch = gAllocEpoch.load(std::memory_order_acquire);
            if (tAllocCacheEpoch != CurEpoch) {
                tAllocCacheEpoch = CurEpoch;
                for (auto& E : tAllocCache) E = {};
                return false;
            }
            for (const auto& E : tAllocCache) {
                if (E.Host && UcAddr >= E.Base && UcAddr < E.End) {
                    OutBase = E.Base;
                    OutHost = E.Host;
                    OutSize = E.End - E.Base;
                    return true;
                }
            }
            return false;
        }

        inline void TlsAllocCacheInsert(uint64_t Base, void* Host, uint64_t Size) {
            if (!Host || Size == 0) return;
            const uint64_t CurEpoch = gAllocEpoch.load(std::memory_order_acquire);
            if (tAllocCacheEpoch != CurEpoch) {
                tAllocCacheEpoch = CurEpoch;
                for (auto& E : tAllocCache) E = {};
            }
            for (auto& E : tAllocCache) {
                if (E.Base == Base) {
                    E.End = Base + Size;
                    E.Host = Host;
                    return;
                }
            }
            tAllocCache[tAllocCacheNext] = { Base, Base + Size, Host };
            tAllocCacheNext = (tAllocCacheNext + 1) & (kTlsAllocCacheSize - 1);
        }

        void RecordHostToUcLocked(void* HostPtr, uint64_t UcAddr) {
            if (!HostPtr) return;
            auto MapIt = HostToUcMap.find(HostPtr);
            if (MapIt == HostToUcMap.end() || UcAddr >= 0xFFFF000000000000ULL || MapIt->second < 0xFFFF000000000000ULL)
                HostToUcMap[HostPtr] = UcAddr;
        }

        std::map<uint64_t, AllocInfo>::iterator FindContainingLocked(uint64_t UcAddr) {
            if (Allocations.empty()) return Allocations.end();
            auto It = Allocations.upper_bound(UcAddr);
            if (It == Allocations.begin()) return Allocations.end();
            --It;
            if (UcAddr >= It->first && UcAddr < It->first + It->second.Size) {
                return It;
            }
            return Allocations.end();
        }

        std::vector<uc_engine*> CollectSafeLocalEngines(uc_engine* CallerUc) {
            std::vector<uc_engine*> Engines;
            if (CallerUc && (CallerUc != UnicornEmu::PrimaryEngine || UnicornEmu::IsPrimaryEngineSafeOnCurrentThread())) {
                Engines.push_back(CallerUc);
            }
            if (UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
                if (Engines.empty() || Engines.front() != UnicornEmu::PrimaryEngine) {
                    Engines.push_back(UnicornEmu::PrimaryEngine);
                }
            }
            return Engines;
        }

        bool HasPeerRunningEngines(uc_engine* CallerUc) {
            if (UnicornEmu::PrimaryEngine &&
                CallerUc != UnicornEmu::PrimaryEngine &&
                !UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
                return true;
            }
            if (CallerUc == UnicornEmu::PrimaryEngine &&
                UnicornEmu::IsPrimaryEngineSafeOnCurrentThread() &&
                UnicornThread::ActiveRunningWorkerCount.load(std::memory_order_acquire) == 0) {
                return false;
            }
            DWORD SelfOsTid = GetCurrentThreadId();
            std::lock_guard<std::mutex> TLock(UnicornThread::ThreadLock);
            for (const auto& [OsTid, Ctx] : UnicornThread::ThreadMap) {
                if (Ctx && Ctx->Running && OsTid != SelfOsTid && Ctx->Engine && Ctx->Engine != CallerUc) {
                    return true;
                }
            }
            for (const auto& [GuestTid, Ctx] : UnicornThread::ThreadByIdMap) {
                (void)GuestTid;
                if (Ctx && Ctx->Running && !Ctx->Finished.load(std::memory_order_acquire) &&
                    Ctx->Engine && Ctx->Engine != CallerUc) {
                    return true;
                }
            }
            return false;
        }

        struct QuarantinedBuf {
            void* HostPtr = nullptr;
            uint64_t Size = 0;
        };
        std::mutex QuarantineLock;
        std::vector<QuarantinedBuf> QuarantinedBuffers;

        void AddToMappedRegions(uint64_t Base, uint64_t Size, void* HostPtr, const std::string& Name, uint32_t Perms) {
            std::unique_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
            for (auto& R : UnicornEmu::MappedRegions) {
                if (R.UcBase == Base) {
                    R.Size = Size;
                    R.HostPtr = HostPtr;
                    R.Name = Name;
                    R.Perms = Perms;
                    UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
                    UnicornEmu::NotifyMappedRegionsMutated();
                    return;
                }
            }
            UnicornEmu::MappedRegions.push_back({ Base, Size, HostPtr, Name, Perms });
            UnicornEmu::NotifyMappedRegionsMutated();
        }

        void RemoveFromMappedRegions(uint64_t Base) {
            std::unique_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
            const size_t OldSize = UnicornEmu::MappedRegions.size();
            UnicornEmu::MappedRegions.erase(
                std::remove_if(UnicornEmu::MappedRegions.begin(), UnicornEmu::MappedRegions.end(),
                    [Base](const MemoryRegion& R) { return R.UcBase == Base; }),
                UnicornEmu::MappedRegions.end());
            if (UnicornEmu::MappedRegions.size() != OldSize) {
                UnicornEmu::RegionsEraseEpoch.fetch_add(1, std::memory_order_release);
                UnicornEmu::NotifyMappedRegionsMutated();
            }
        }

        uint64_t AllocatePoolInternal(uc_engine* Uc, uint64_t Size, const char* Name, const char* LogKind) {
            if (!Uc) Uc = UnicornEmu::PrimaryEngine;
            if (Size == 0) Size = 0x1000;
            uint64_t AlignedSize = PAGE_ALIGN_UP(Size);
            std::string NameStr = Name ? std::string(Name) : std::string("Pool");

            if (AlignedSize <= kPoolArenaMaxAlloc) {
                uint64_t CarvedAddr = 0;
                void* CarvedHost = nullptr;
                {
                    std::unique_lock<std::shared_mutex> Guard(PoolLock);
                    if (gPoolArena.Host && gPoolArena.MappedInPrimary &&
                        NextPoolAddr == gPoolArena.End &&
                        gPoolArena.Cursor + AlignedSize <= gPoolArena.End) {
                        CarvedAddr = gPoolArena.Cursor;
                        gPoolArena.Cursor += AlignedSize;
                        CarvedHost = gPoolArena.Host + (CarvedAddr - gPoolArena.Base);
                        Allocations[CarvedAddr] = AllocInfo{ CarvedHost, AlignedSize, NameStr, false, true };
                        HostToUcMap[CarvedHost] = CarvedAddr;
                    }
                }
                if (CarvedAddr) {
                    if (Uc && Uc != UnicornEmu::PrimaryEngine) {
                        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                        (void)uc_mem_map_ptr(Uc, CarvedAddr, AlignedSize, UC_PROT_ALL, CarvedHost);
                    }
                    GuestPageTables::NotifyVaRangeChanged(CarvedAddr, CarvedAddr + AlignedSize);
                    return CarvedAddr;
                }
                if (UnicornEmu::IsPrimaryEngineSafeOnCurrentThread()) {
                    void* ArenaHost = _aligned_malloc((size_t)kPoolArenaSize, 0x1000);
                    if (ArenaHost) {
                        memset(ArenaHost, 0, (size_t)kPoolArenaSize);
                        uint64_t ArenaBase = 0;
                        {
                            std::unique_lock<std::shared_mutex> Guard(PoolLock);
                            ArenaBase = NextPoolAddr;
                            NextPoolAddr += kPoolArenaSize;
                        }
                        auto Engines = CollectSafeLocalEngines(Uc);
                        bool MappedOk = Engines.empty();
                        {
                            std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                            for (uc_engine* TargetUc : Engines) {
                                uc_err Err = uc_mem_map_ptr(TargetUc, ArenaBase, kPoolArenaSize, UC_PROT_ALL, ArenaHost);
                                if (TargetUc == Uc || TargetUc == UnicornEmu::PrimaryEngine) {
                                    if (Err == UC_ERR_OK) MappedOk = true;
                                }
                            }
                        }
                        if (MappedOk) {
                            AddToMappedRegions(ArenaBase, kPoolArenaSize, ArenaHost, "PoolArena", UC_PROT_ALL);
                            {
                                std::unique_lock<std::shared_mutex> Guard(PoolLock);
                                OwnedSharedSlabs.push_back(ArenaHost);
                                gLivePoolArenas.push_back({ ArenaBase, ArenaBase + kPoolArenaSize, (uint8_t*)ArenaHost });
                                gPoolArena = { ArenaBase, ArenaBase + AlignedSize, ArenaBase + kPoolArenaSize, (uint8_t*)ArenaHost, true };
                                Allocations[ArenaBase] = AllocInfo{ ArenaHost, AlignedSize, NameStr, false, true };
                                RecordHostToUcLocked(ArenaHost, ArenaBase);
                            }
                            GuestPageTables::NotifyVaRangeChanged(ArenaBase, ArenaBase + AlignedSize);
                            return ArenaBase;
                        }
                        _aligned_free(ArenaHost);
                    }
                }
            }

            void* HostBuf = _aligned_malloc(AlignedSize, 0x1000);
            if (!HostBuf) {
                Logger::Log("{RED}%s '%s' FAILED: size=0x%llx{RESET}\n", LogKind, Name ? Name : "", AlignedSize);
                return 0;
            }
            memset(HostBuf, 0, AlignedSize);

            uint64_t CurrentAddr = 0;
            {
                std::unique_lock<std::shared_mutex> Guard(PoolLock);
                CurrentAddr = NextPoolAddr;
                NextPoolAddr += AlignedSize;
                Allocations[CurrentAddr] = AllocInfo{ HostBuf, AlignedSize, NameStr, true, false };
                HostToUcMap[HostBuf] = CurrentAddr;
            }

            auto Engines = CollectSafeLocalEngines(Uc);
            bool PrimaryMappedOk = Engines.empty();
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                for (uc_engine* TargetUc : Engines) {
                    uc_err Err = uc_mem_map_ptr(TargetUc, CurrentAddr, AlignedSize, UC_PROT_ALL, HostBuf);
                    if (TargetUc == Uc || TargetUc == UnicornEmu::PrimaryEngine) {
                        if (Err == UC_ERR_OK) PrimaryMappedOk = true;
                    }
                }
            }

            if (!PrimaryMappedOk && Uc) {
                Logger::Log("{RED}%s '%s' uc_mem_map_ptr FAILED: 0x%llx size=0x%llx{RESET}\n",
                    LogKind, Name ? Name : "", CurrentAddr, AlignedSize);
                {
                    std::unique_lock<std::shared_mutex> Guard(PoolLock);
                    HostToUcMap.erase(HostBuf);
                    Allocations.erase(CurrentAddr);
                }
                _aligned_free(HostBuf);
                return 0;
            }

            AddToMappedRegions(CurrentAddr, AlignedSize, HostBuf, NameStr, UC_PROT_ALL);
            GuestPageTables::NotifyVaRangeChanged(CurrentAddr, CurrentAddr + AlignedSize);

            if (UnicornEmu::DiagnosticHooksEnabled) {
                Logger::Log("{BLU}%s '%s': 0x%llx (size=0x%llx){RESET}\n",
                    LogKind, Name ? Name : "", CurrentAddr, AlignedSize);
            }

            return CurrentAddr;
        }
    } // namespace
} // namespace UnicornMem

uint64_t UnicornMem::AllocatePool(uc_engine* Uc, uint64_t Size) {
    return AllocatePoolInternal(Uc, Size, nullptr, "Pool alloc");
}

uint64_t UnicornMem::AllocatePoolWithTag(uc_engine* Uc, uint64_t Size, uint32_t Tag) {
    char TagStr[5] = {};
    memcpy(TagStr, &Tag, 4);
    return AllocatePoolInternal(Uc, Size, TagStr, "Pool alloc tag");
}

void UnicornMem::FreePool(uc_engine* Uc, uint64_t UcAddr) {
    void* HostBuf = nullptr;
    uint64_t Size = 0;
    bool SharedSlab = false;
    {
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        auto It = Allocations.find(UcAddr);
        if (It == Allocations.end()) {
            Logger::Log("{RED}Pool free: 0x%llx not found{RESET}\n", UcAddr);
            return;
        }
        HostBuf = It->second.HostPtr;
        Size = It->second.Size;
        SharedSlab = It->second.PartOfSharedSlab;
        HostToUcMap.erase(HostBuf);
        Allocations.erase(It);
    }

    if (SharedSlab) {
        ClearPageProtection(UcAddr, Size, true);
        if (HostBuf) {
            ProcessVmManager::UnregisterPhysicalPagesForHostRange(HostBuf, Size);
        }
        BumpAllocEpoch();
        return;
    }

    BumpAllocEpoch();
    RemoveFromMappedRegions(UcAddr);
    ClearPageProtection(UcAddr, Size, false);
    if (HostBuf) {
        ProcessVmManager::UnregisterPhysicalPagesForHostRange(HostBuf, Size);
    }

    if (Size > 0) {
        GuestPageTables::NotifyVaRangeChanged(UcAddr, UcAddr + Size);
        auto Engines = CollectSafeLocalEngines(Uc);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (uc_engine* TargetUc : Engines) {
            uc_mem_unmap(TargetUc, UcAddr, Size);
        }
    }

    if (HostBuf) {
        if (HasPeerRunningEngines(Uc)) {
            std::lock_guard<std::mutex> QGuard(QuarantineLock);
            QuarantinedBuffers.push_back({ HostBuf, Size });
            gQuarantineCount.store(QuarantinedBuffers.size(), std::memory_order_relaxed);
        } else {
            if (Size > 0) {
                memset(HostBuf, 0xDD, (size_t)Size);
            }
            _aligned_free(HostBuf);
            if (gQuarantineCount.load(std::memory_order_relaxed) > 0) {
                DrainQuarantine();
            }
        }
    }

    if (UnicornEmu::DiagnosticHooksEnabled)
        Logger::Log("{BLU}Pool free: 0x%llx{RESET}\n", UcAddr);
}

uint64_t UnicornMem::AllocateVariable(uc_engine* Uc, uint64_t Size, const char* Name) {
    if (UnicornEmu::DiagnosticHooksEnabled)
        Logger::Log("{BLU}Allocate Request raw size: %llu{RESET}\n", (unsigned long long)Size);
    return AllocatePoolInternal(Uc, Size, Name, "Variable alloc");
}

void* UnicornMem::UcToHost(uint64_t UcAddr) {
    uint64_t Base = 0, Size = 0;
    void* Host = nullptr;
    if (TlsAllocCacheLookup(UcAddr, Base, Host, Size)) {
        return static_cast<uint8_t*>(Host) + (UcAddr - Base);
    }
    std::shared_lock<std::shared_mutex> Guard(PoolLock);
    auto It = FindContainingLocked(UcAddr);
    if (It == Allocations.end()) return nullptr;
    uint64_t Sz = It->second.Size ? It->second.Size : 0x1000;
    TlsAllocCacheInsert(It->first, It->second.HostPtr, Sz);
    return static_cast<uint8_t*>(It->second.HostPtr) + (UcAddr - It->first);
}

void* UnicornMem::ResolveGuestToHost(uint64_t UcAddr) {
    if (!UcAddr) return nullptr;
    bool Blocked = false;
    if (void* Ov = GuestPageTables::ResolveEnginePteOverrideHostPtr(nullptr, UcAddr, Blocked))
        return Ov;
    if (Blocked)
        return nullptr;
    if (void* P = UcToHost(UcAddr)) return P;
    if (GuestPageTables::IsSelfRefVa(UcAddr)) return GuestPageTables::ResolveSelfRefVa(nullptr, UcAddr);
    if (GuestPageTables::IsPfnDatabaseVa(UcAddr)) return GuestPageTables::ResolvePfnDatabaseVa(nullptr, UcAddr);
    return ProcessVmManager::ResolveProcessOrAliasVaToHostPtr(UcAddr);
}

bool UnicornMem::ReadGuestBytes(uc_engine* Uc, uint64_t Va, void* OutBuf, size_t Size) {
    if (Size == 0) return true;
    if (!Va || !OutBuf) return false;
    if (Va + Size < Va) return false;
    if (!Uc) {
        Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    }
    uint8_t* Dst = static_cast<uint8_t*>(OutBuf);
    uint64_t Cur = Va;
    size_t Rem = Size;
    const bool HasCr3Ov = GuestPageTables::HasAnyCr3Overrides();
    while (Rem > 0) {
        if (!HasCr3Ov && !GuestPageTables::IsSelfRefVa(Cur) && !GuestPageTables::IsPfnDatabaseVa(Cur)) {
            uint64_t Base = 0, AllocSize = 0;
            void* Host = nullptr;
            if (FindAllocation(Cur, Base, Host, AllocSize) && Host) {
                size_t Contig = (size_t)((Base + AllocSize) - Cur);
                size_t Chunk = (std::min)(Rem, Contig);
                uint64_t End = Cur + Chunk;
                if (Cur < GuestPageTables::kSelfRefWindowStart && End > GuestPageTables::kSelfRefWindowStart)
                    Chunk = (size_t)(GuestPageTables::kSelfRefWindowStart - Cur);
                if (Cur < GuestPageTables::kPfnDatabaseBaseVa && Cur + Chunk > GuestPageTables::kPfnDatabaseBaseVa)
                    Chunk = (size_t)(GuestPageTables::kPfnDatabaseBaseVa - Cur);
                memcpy(Dst, static_cast<const uint8_t*>(Host) + (Cur - Base), Chunk);
                Dst += Chunk;
                Cur += Chunk;
                Rem -= Chunk;
                continue;
            }
        }
        size_t PageOff = (size_t)(Cur & 0xFFFULL);
        size_t Chunk = (std::min)(Rem, (size_t)0x1000u - PageOff);
        if (const void* HostPtr = ResolveGuestToHost(Cur)) {
            memcpy(Dst, HostPtr, Chunk);
        } else if (Uc && uc_mem_read(Uc, Cur, Dst, Chunk) == UC_ERR_OK) {
            // copied via Unicorn
        } else {
            return false;
        }
        Dst += Chunk;
        Cur += Chunk;
        Rem -= Chunk;
    }
    return true;
}

bool UnicornMem::WriteGuestBytes(uc_engine* Uc, uint64_t Va, const void* InBuf, size_t Size) {
    if (Size == 0) return true;
    if (!Va || !InBuf) return false;
    if (Va + Size < Va) return false;
    if (!Uc) {
        Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    }
    const uint8_t* Src = static_cast<const uint8_t*>(InBuf);
    uint64_t Cur = Va;
    size_t Rem = Size;
    const bool HasCr3Ov = GuestPageTables::HasAnyCr3Overrides();
    while (Rem > 0) {
        if (!HasCr3Ov && !GuestPageTables::IsSelfRefVa(Cur) && !GuestPageTables::IsPfnDatabaseVa(Cur)) {
            uint64_t Base = 0, AllocSize = 0;
            void* Host = nullptr;
            if (FindAllocation(Cur, Base, Host, AllocSize) && Host) {
                size_t Contig = (size_t)((Base + AllocSize) - Cur);
                size_t Chunk = (std::min)(Rem, Contig);
                uint64_t End = Cur + Chunk;
                if (Cur < GuestPageTables::kSelfRefWindowStart && End > GuestPageTables::kSelfRefWindowStart)
                    Chunk = (size_t)(GuestPageTables::kSelfRefWindowStart - Cur);
                if (Cur < GuestPageTables::kPfnDatabaseBaseVa && Cur + Chunk > GuestPageTables::kPfnDatabaseBaseVa)
                    Chunk = (size_t)(GuestPageTables::kPfnDatabaseBaseVa - Cur);
                memcpy(static_cast<uint8_t*>(Host) + (Cur - Base), Src, Chunk);
                Src += Chunk;
                Cur += Chunk;
                Rem -= Chunk;
                continue;
            }
        }
        size_t PageOff = (size_t)(Cur & 0xFFFULL);
        size_t Chunk = (std::min)(Rem, (size_t)0x1000u - PageOff);
        if (void* HostPtr = ResolveGuestToHost(Cur)) {
            memcpy(HostPtr, Src, Chunk);
        } else if (Uc && uc_mem_write(Uc, Cur, Src, Chunk) == UC_ERR_OK) {
            // written via Unicorn
        } else {
            return false;
        }
        Src += Chunk;
        Cur += Chunk;
        Rem -= Chunk;
    }
    return true;
}

bool UnicornMem::ReadGuestUnicodeString(uc_engine* Uc, uint64_t UsVa, std::wstring& Out, size_t MaxChars) {
    Out.clear();
    if (!UsVa) return false;
    struct RawUnicodeString {
        uint16_t Length;
        uint16_t MaximumLength;
        uint32_t Pad;
        uint64_t Buffer;
    } Us{};
    if (!ReadGuestBytes(Uc, UsVa, &Us, sizeof(Us)))
        return false;
    if (Us.Length == 0 || !Us.Buffer)
        return true;
    size_t Chars = Us.Length / sizeof(wchar_t);
    if (Chars > MaxChars) Chars = MaxChars;
    if (Chars == 0) return true;
    Out.assign(Chars, L'\0');
    if (!ReadGuestBytes(Uc, Us.Buffer, Out.data(), Chars * sizeof(wchar_t))) {
        Out.clear();
        return false;
    }
    return true;
}

uint64_t UnicornMem::HostToUc(void* HostPtr) {
    std::shared_lock<std::shared_mutex> Guard(PoolLock);
    auto It = HostToUcMap.find(HostPtr);
    return (It != HostToUcMap.end()) ? It->second : 0;
}

bool UnicornMem::IsTracked(uint64_t UcAddr) {
    std::shared_lock<std::shared_mutex> Guard(PoolLock);
    return FindContainingLocked(UcAddr) != Allocations.end();
}

void UnicornMem::TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name) {
    std::unique_lock<std::shared_mutex> Guard(PoolLock);
    uint64_t AlignedSize = PAGE_ALIGN_UP(Size);
    const bool Replaced = (Allocations.find(UcAddr) != Allocations.end());
    Allocations[UcAddr] = AllocInfo{ HostPtr, AlignedSize, Name ? std::string(Name) : std::string(), false };
    RecordHostToUcLocked(HostPtr, UcAddr);
    if (Replaced) BumpAllocEpoch();
    Logger::Log("{BLU}Track existing '%s': 0x%llx -> host %p (size=0x%llx){RESET}\n",
        Name ? Name : "unnamed", UcAddr, HostPtr, AlignedSize);
}

void UnicornMem::TrackExistingOwned(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name) {
    std::unique_lock<std::shared_mutex> Guard(PoolLock);
    uint64_t AlignedSize = PAGE_ALIGN_UP(Size);
    const bool Replaced = (Allocations.find(UcAddr) != Allocations.end());
    Allocations[UcAddr] = AllocInfo{ HostPtr, AlignedSize, Name ? std::string(Name) : std::string(), true, false, false };
    RecordHostToUcLocked(HostPtr, UcAddr);
    if (Replaced) BumpAllocEpoch();
    Logger::Log("{BLU}Track existing owned '%s': 0x%llx -> host %p (size=0x%llx){RESET}\n",
        Name ? Name : "unnamed", UcAddr, HostPtr, AlignedSize);
}

void UnicornMem::TrackExistingOwnedVirtualAlloc(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name) {
    std::unique_lock<std::shared_mutex> Guard(PoolLock);
    uint64_t AlignedSize = PAGE_ALIGN_UP(Size);
    const bool Replaced = (Allocations.find(UcAddr) != Allocations.end());
    Allocations[UcAddr] = AllocInfo{ HostPtr, AlignedSize, Name ? std::string(Name) : std::string(), true, false, true };
    RecordHostToUcLocked(HostPtr, UcAddr);
    if (Replaced) BumpAllocEpoch();
    Logger::Log("{BLU}Track existing owned VA '%s': 0x%llx -> host %p (size=0x%llx){RESET}\n",
        Name ? Name : "unnamed", UcAddr, HostPtr, AlignedSize);
}

void UnicornMem::TrackExistingRegion(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name, uint32_t Perms) {
    uint64_t AlignedSize = PAGE_ALIGN_UP(Size ? Size : 0x1000ULL);
    TrackExisting(UcAddr, HostPtr, AlignedSize, Name);
    AddToMappedRegions(UcAddr, AlignedSize, HostPtr, Name ? std::string(Name) : std::string("Region"), Perms ? Perms : UC_PROT_ALL);
}

void UnicornMem::TrackSnapshotSlab(uint64_t SlabBase, void* SlabHost, uint64_t SlabSize, uint32_t Perms,
    const std::vector<std::pair<uint64_t, uint64_t>>& SubAllocs)
{
    uint64_t AlignedSlabSize = PAGE_ALIGN_UP(SlabSize ? SlabSize : 0x1000ULL);
    uint32_t EffPerms = Perms ? Perms : UC_PROT_ALL;
    {
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        OwnedSharedSlabs.push_back(SlabHost);
        if (SubAllocs.empty()) {
            Allocations[SlabBase] = AllocInfo{ SlabHost, AlignedSlabSize, "SnapshotRegion", false, true };
            RecordHostToUcLocked(SlabHost, SlabBase);
        } else {
            for (const auto& [SubBase, SubSize] : SubAllocs) {
                void* SubHost = static_cast<uint8_t*>(SlabHost) + (SubBase - SlabBase);
                uint64_t SubAligned = PAGE_ALIGN_UP(SubSize ? SubSize : 0x1000ULL);
                Allocations[SubBase] = AllocInfo{ SubHost, SubAligned, "SnapshotRegion", false, true };
                RecordHostToUcLocked(SubHost, SubBase);
            }
        }
        BumpAllocEpoch();
    }
    AddToMappedRegions(SlabBase, AlignedSlabSize, SlabHost, "SnapshotRegion", EffPerms);
}

void UnicornMem::Untrack(uint64_t UcAddr) {
    uint64_t Size = 0;
    void* HostBuf = nullptr;
    bool SharedSlab = false;
    {
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        auto It = Allocations.find(UcAddr);
        if (It != Allocations.end()) {
            Size = It->second.Size;
            HostBuf = It->second.HostPtr;
            SharedSlab = It->second.PartOfSharedSlab;
            if (It->second.HostPtr) {
                auto MapIt = HostToUcMap.find(It->second.HostPtr);
                if (MapIt != HostToUcMap.end() && MapIt->second == UcAddr) {
                    HostToUcMap.erase(MapIt);
                }
            }
            Allocations.erase(It);
            BumpAllocEpoch();
        }
    }
    if (!SharedSlab) {
        RemoveFromMappedRegions(UcAddr);
    }
    if (HostBuf) {
        ProcessVmManager::UnregisterPhysicalPagesForHostRange(HostBuf, Size);
    }
    if (Size > 0) {
        ClearPageProtection(UcAddr, Size);
    }
}

void UnicornMem::ReleaseAllOwnedBuffers() {
    std::unordered_set<void*> ToFreeAligned;
    std::unordered_set<void*> ToFreeVirtual;
    {
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        for (const auto& [Addr, Info] : Allocations) {
            (void)Addr;
            if (Info.OwnsHostPtr && Info.HostPtr) {
                if (Info.IsVirtualAlloc) {
                    ToFreeVirtual.insert(Info.HostPtr);
                } else {
                    ToFreeAligned.insert(Info.HostPtr);
                }
            }
        }
        for (void* Slab : OwnedSharedSlabs) {
            if (Slab) ToFreeAligned.insert(Slab);
        }
        OwnedSharedSlabs.clear();
        gLivePoolArenas.clear();
        gPoolArena = {};
        Allocations.clear();
        HostToUcMap.clear();
        NextPoolAddr = POOL_BASE_UC;
        NextUsermodeAddr = USERMODE_MAPPING_BASE;
        BumpAllocEpoch();
    }
    for (void* Ptr : ToFreeAligned) {
        _aligned_free(Ptr);
    }
    for (void* Ptr : ToFreeVirtual) {
        VirtualFree(Ptr, 0, MEM_RELEASE);
    }
    DrainQuarantine();
}

void UnicornMem::ResetPoolArena() {
    std::unique_lock<std::shared_mutex> Guard(PoolLock);
    for (const auto& Slab : gLivePoolArenas) {
        if (!Slab.Host || Slab.End <= Slab.Base) continue;
        if (Slab.End > NextPoolAddr) NextPoolAddr = Slab.End;
        auto It = Allocations.lower_bound(Slab.Base);
        while (It != Allocations.end() && It->first < Slab.End) {
            auto MapIt = HostToUcMap.find(It->second.HostPtr);
            if (MapIt != HostToUcMap.end() && MapIt->second == It->first) HostToUcMap.erase(MapIt);
            It = Allocations.erase(It);
        }
        Allocations[Slab.Base] = AllocInfo{ Slab.Host, Slab.End - Slab.Base, "PoolArenaRestored", false, true };
        RecordHostToUcLocked(Slab.Host, Slab.Base);
    }
    if (gPoolArena.End > NextPoolAddr) NextPoolAddr = gPoolArena.End;
    gLivePoolArenas.clear();
    gPoolArena = {};
    BumpAllocEpoch();
}

void UnicornMem::QuarantineHostBuffer(uc_engine* CallerUc, void* HostPtr, uint64_t Size) {
    if (!HostPtr) return;
    if (HasPeerRunningEngines(CallerUc)) {
        std::lock_guard<std::mutex> QGuard(QuarantineLock);
        QuarantinedBuffers.push_back({ HostPtr, Size });
        gQuarantineCount.store(QuarantinedBuffers.size(), std::memory_order_relaxed);
    } else {
        if (Size > 0) {
            memset(HostPtr, 0xDD, (size_t)Size);
        }
        _aligned_free(HostPtr);
        if (gQuarantineCount.load(std::memory_order_relaxed) > 0) {
            DrainQuarantine();
        }
    }
}

void UnicornMem::DrainQuarantine() {
    if (gQuarantineCount.load(std::memory_order_relaxed) == 0) {
        return;
    }
    if (HasPeerRunningEngines(nullptr)) {
        return;
    }
    std::vector<QuarantinedBuf> ToFree;
    {
        std::lock_guard<std::mutex> QGuard(QuarantineLock);
        ToFree.swap(QuarantinedBuffers);
        gQuarantineCount.store(0, std::memory_order_relaxed);
    }
    for (const auto& Q : ToFree) {
        if (Q.HostPtr) {
            if (Q.Size > 0) {
                memset(Q.HostPtr, 0xDD, (size_t)Q.Size);
            }
            _aligned_free(Q.HostPtr);
        }
    }
}

bool UnicornMem::FindAllocation(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize) {
    if (TlsAllocCacheLookup(UcAddr, OutBase, OutHost, OutSize)) {
        return true;
    }
    std::shared_lock<std::shared_mutex> Guard(PoolLock);
    auto It = FindContainingLocked(UcAddr);
    if (It == Allocations.end()) return false;
    OutBase = It->first;
    OutHost = It->second.HostPtr;
    OutSize = It->second.Size ? It->second.Size : 0x1000;
    TlsAllocCacheInsert(OutBase, OutHost, OutSize);
    return true;
}

uint64_t UnicornMem::AllocateUsermode(uc_engine* Uc, uint64_t Size, void* HostBuf) {
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Size == 0) Size = 0x1000;
    uint64_t AlignedSize = PAGE_ALIGN_UP(Size);

    uint64_t CurrentAddr = 0;
    {
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        CurrentAddr = NextUsermodeAddr;
        if (CurrentAddr < 0x7FFF0000ULL && CurrentAddr + AlignedSize > 0x7FFE0000ULL) {
            CurrentAddr = 0x7FFF0000ULL;
        }
        if (CurrentAddr + AlignedSize >= 0x7FFFFFFEFFFFULL) {
            Logger::Log("{RED}AllocateUsermode: exhausted usermode address space{RESET}\n");
            return 0;
        }
        NextUsermodeAddr = CurrentAddr + AlignedSize;
        Allocations[CurrentAddr] = AllocInfo{ HostBuf, AlignedSize, "UsermodeMapping", false };
        auto MapIt = HostToUcMap.find(HostBuf);
        if (MapIt == HostToUcMap.end() || MapIt->second < 0xFFFF000000000000ULL) {
            HostToUcMap[HostBuf] = CurrentAddr;
        }
    }

    auto Engines = CollectSafeLocalEngines(Uc);
    bool MappedOk = Engines.empty();
    {
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (uc_engine* TargetUc : Engines) {
            uc_err Err = uc_mem_map_ptr(TargetUc, CurrentAddr, AlignedSize, UC_PROT_ALL, HostBuf);
            if (TargetUc == Uc || TargetUc == UnicornEmu::PrimaryEngine) {
                if (Err == UC_ERR_OK) MappedOk = true;
            }
        }
    }

    if (!MappedOk && Uc) {
        Logger::Log("{RED}AllocateUsermode uc_mem_map_ptr FAILED: 0x%llx size=0x%llx{RESET}\n",
            CurrentAddr, AlignedSize);
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        HostToUcMap.erase(HostBuf);
        Allocations.erase(CurrentAddr);
        return 0;
    }

    AddToMappedRegions(CurrentAddr, AlignedSize, HostBuf, "UsermodeMapping", UC_PROT_ALL);
    GuestPageTables::NotifyVaRangeChanged(CurrentAddr, CurrentAddr + AlignedSize);

    Logger::Log("{BLU}AllocateUsermode: 0x%llx -> host %p (size=0x%llx){RESET}\n", CurrentAddr, HostBuf, AlignedSize);
    return CurrentAddr;
}

void UnicornMem::FreeUsermode(uc_engine* Uc, uint64_t UcAddr) {
    uint64_t Base = 0;
    void* HostBuf = nullptr;
    uint64_t AllocSize = 0;
    {
        std::unique_lock<std::shared_mutex> Guard(PoolLock);
        auto It = FindContainingLocked(UcAddr);
        if (It == Allocations.end()) {
            Logger::Log("{YEL}FreeUsermode: 0x%llx not found{RESET}\n", UcAddr);
            return;
        }
        Base = It->first;
        HostBuf = It->second.HostPtr;
        AllocSize = It->second.Size;
        auto MapIt = HostToUcMap.find(HostBuf);
        if (MapIt != HostToUcMap.end() && MapIt->second == Base) {
            HostToUcMap.erase(MapIt);
        }
        Allocations.erase(It);
        BumpAllocEpoch();
    }

    RemoveFromMappedRegions(Base);
    ClearPageProtection(Base, AllocSize, false);

    if (AllocSize > 0) {
        GuestPageTables::NotifyVaRangeChanged(Base, Base + AllocSize);
        auto Engines = CollectSafeLocalEngines(Uc);
        std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
        for (uc_engine* TargetUc : Engines) {
            uc_mem_unmap(TargetUc, Base, AllocSize);
        }
    }

    Logger::Log("{BLU}FreeUsermode: 0x%llx (size=0x%llx){RESET}\n", Base, AllocSize);
}

namespace {
std::string HexEncodeAscii(const std::string& S) {
    static const char kHex[] = "0123456789abcdef";
    std::string Out;
    Out.reserve(S.size() * 2);
    for (unsigned char C : S) {
        Out.push_back(kHex[(C >> 4) & 0xFu]);
        Out.push_back(kHex[C & 0xFu]);
    }
    return Out.empty() ? std::string("-") : Out;
}
} // namespace

void UnicornMem::ExportPoolMetadata(std::ostream& Out, uint32_t& OutCount) {
    OutCount = 0;
    std::shared_lock<std::shared_mutex> Lock(PoolLock);
    char Buf[128] = {};
    for (const auto& [Base, Info] : Allocations) {
        if (Base < POOL_BASE_UC || Base >= POOL_BASE_UC + 0x200000000ULL)
            continue;
        std::string Enc = HexEncodeAscii(Info.Name);
        snprintf(Buf, sizeof(Buf), "0x%llx\t0x%llx\t%u\t",
            (unsigned long long)Base, (unsigned long long)Info.Size, Info.OwnsHostPtr ? 1u : 0u);
        Out << Buf << Enc << "\n";
        OutCount++;
    }
}

bool UnicornMem::ImportPoolMetadata(std::istream& In, uint32_t ExpectedCount) {
    std::string Line;
    uint32_t Loaded = 0;
    std::string DecName;
    std::unique_lock<std::shared_mutex> Lock(PoolLock);
    bool Mutated = false;
    while (std::getline(In, Line)) {
        if (!Line.empty() && Line.back() == '\r') Line.pop_back();
        if (Line.empty() || Line[0] == '#') continue;
        size_t T1 = Line.find('\t');
        size_t T2 = (T1 == std::string::npos) ? std::string::npos : Line.find('\t', T1 + 1);
        size_t T3 = (T2 == std::string::npos) ? std::string::npos : Line.find('\t', T2 + 1);
        if (T1 == std::string::npos || T2 == std::string::npos || T3 == std::string::npos) {
            if (Mutated) BumpAllocEpoch();
            return false;
        }
        Line[T1] = '\0';
        Line[T2] = '\0';
        Line[T3] = '\0';
        const char* SBase = Line.c_str();
        const char* SSize = Line.c_str() + T1 + 1;
        const char* SEnc = Line.c_str() + T3 + 1;
        size_t EncLen = Line.size() - (T3 + 1);
        DecName.clear();
        if (!(EncLen == 1 && SEnc[0] == '-')) {
            if ((EncLen & 1u) != 0) {
                if (Mutated) BumpAllocEpoch();
                return false;
            }
            DecName.reserve(EncLen / 2);
            auto Nib = [](char C) -> int { return (C >= '0' && C <= '9') ? C - '0' : (C >= 'a' && C <= 'f') ? 10 + C - 'a' : (C >= 'A' && C <= 'F') ? 10 + C - 'A' : -1; };
            for (size_t I = 0; I < EncLen; I += 2) {
                int Hi = Nib(SEnc[I]), Lo = Nib(SEnc[I + 1]);
                if (Hi < 0 || Lo < 0) {
                    if (Mutated) BumpAllocEpoch();
                    return false;
                }
                DecName.push_back((char)((Hi << 4) | Lo));
            }
        }
        uint64_t Base = _strtoui64(SBase, nullptr, 16);
        uint64_t Size = _strtoui64(SSize, nullptr, 16);
        if (!Base || !Size || Size > (512ULL * 1024ULL * 1024ULL)) {
            if (Mutated) BumpAllocEpoch();
            return false;
        }
        auto It = Allocations.find(Base);
        if (It != Allocations.end() && It->second.Size == Size) {
            if (!DecName.empty()) It->second.Name = DecName;
        } else {
            auto C = FindContainingLocked(Base);
            if (C != Allocations.end() && C->second.PartOfSharedSlab) {
                // Span across adjacent PartOfSharedSlab entries so >64 MiB multi-chunk allocations coalesce cleanly.
                uint64_t RunBase = C->first;
                uint8_t* RunHost = static_cast<uint8_t*>(C->second.HostPtr);
                uint64_t RunEnd = RunBase + C->second.Size;
                std::string OldName = C->second.Name;
                auto RunEndIt = C;
                ++RunEndIt;
                while (RunEnd < Base + Size && RunEndIt != Allocations.end()) {
                    if (!RunEndIt->second.PartOfSharedSlab || RunEndIt->first != RunEnd) break;
                    uint8_t* NextHost = static_cast<uint8_t*>(RunEndIt->second.HostPtr);
                    if (NextHost != RunHost + (RunEnd - RunBase)) break;
                    RunEnd += RunEndIt->second.Size;
                    ++RunEndIt;
                }
                if (Base + Size <= RunEnd) {
                    for (auto EraseIt = C; EraseIt != RunEndIt; ) {
                        auto MapIt = HostToUcMap.find(EraseIt->second.HostPtr);
                        if (MapIt != HostToUcMap.end() && MapIt->second == EraseIt->first) {
                            HostToUcMap.erase(MapIt);
                        }
                        EraseIt = Allocations.erase(EraseIt);
                    }
                    if (RunBase < Base) {
                        Allocations[RunBase] = AllocInfo{ RunHost, Base - RunBase, OldName, false, true };
                        RecordHostToUcLocked(RunHost, RunBase);
                    }
                    uint8_t* MidHost = RunHost + (Base - RunBase);
                    Allocations[Base] = AllocInfo{ MidHost, Size, DecName.empty() ? OldName : DecName, false, true };
                    RecordHostToUcLocked(MidHost, Base);
                    if (Base + Size < RunEnd) {
                        uint8_t* TailHost = RunHost + (Base + Size - RunBase);
                        Allocations[Base + Size] = AllocInfo{ TailHost, RunEnd - (Base + Size), OldName, false, true };
                        RecordHostToUcLocked(TailHost, Base + Size);
                    }
                    Mutated = true;
                }
            }
        }
        Loaded++;
    }
    if (Mutated) BumpAllocEpoch();
    return Loaded == ExpectedCount;
}
