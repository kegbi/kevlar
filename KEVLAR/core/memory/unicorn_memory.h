#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>
#include <iosfwd>
#include <map>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <utility>
#include <vector>
#include <windows.h>

#define PAGE_ALIGN_UP(x) (((x) + 0xFFF) & ~0xFFFULL)

namespace UnicornMem {

struct AllocInfo {
    void* HostPtr = nullptr;
    uint64_t Size = 0;
    std::string Name;
    bool OwnsHostPtr = false;
    bool PartOfSharedSlab = false;
    bool IsVirtualAlloc = false;
};

extern uint64_t NextPoolAddr;
extern uint64_t NextUsermodeAddr;
extern std::map<uint64_t, AllocInfo> Allocations;
extern std::unordered_map<void*, uint64_t> HostToUcMap;
extern std::shared_mutex PoolLock;

uint64_t AllocatePool(uc_engine* Uc, uint64_t Size);
uint64_t AllocatePoolWithTag(uc_engine* Uc, uint64_t Size, uint32_t Tag);
void FreePool(uc_engine* Uc, uint64_t UcAddr);
uint64_t AllocateVariable(uc_engine* Uc, uint64_t Size, const char* Name);
uint64_t AllocateUsermode(uc_engine* Uc, uint64_t Size, void* HostBuf);
void FreeUsermode(uc_engine* Uc, uint64_t UcAddr);
void* UcToHost(uint64_t UcAddr);
void* ResolveGuestToHost(uint64_t UcAddr);
bool ReadGuestBytes(uc_engine* Uc, uint64_t Va, void* OutBuf, size_t Size);
bool WriteGuestBytes(uc_engine* Uc, uint64_t Va, const void* InBuf, size_t Size);
bool ReadGuestUnicodeString(uc_engine* Uc, uint64_t UsVa, std::wstring& Out, size_t MaxChars = 32767);
uint64_t HostToUc(void* HostPtr);
bool IsTracked(uint64_t UcAddr);
void TrackExisting(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name);
void TrackExistingOwned(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name);
void TrackExistingOwnedVirtualAlloc(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name);
void TrackExistingRegion(uint64_t UcAddr, void* HostPtr, uint64_t Size, const char* Name, uint32_t Perms);
void TrackSnapshotSlab(uint64_t SlabBase, void* SlabHost, uint64_t SlabSize, uint32_t Perms,
    const std::vector<std::pair<uint64_t, uint64_t>>& SubAllocs);
void Untrack(uint64_t UcAddr);
void ReleaseAllOwnedBuffers();
void ResetPoolArena();
void QuarantineHostBuffer(uc_engine* CallerUc, void* HostPtr, uint64_t Size);
void DrainQuarantine();
bool FindAllocation(uint64_t UcAddr, uint64_t& OutBase, void*& OutHost, uint64_t& OutSize);
void SetPageProtection(uc_engine* CallerUc, uint64_t UcAddr, uint64_t Size, uint32_t Perms);
void SetLogicalPageProtection(uint64_t UcAddr, uint64_t Size, uint32_t Perms);
uint32_t GetPageProtection(uint64_t UcAddr, uint32_t DefaultPerms = UC_PROT_ALL);
bool TryGetUniformRangeProtection(uint64_t StartVa, uint64_t Size, uint32_t DefaultPerms, uint32_t& OutPerms);
void ClearPageProtection(uint64_t UcAddr, uint64_t Size, bool NotifyPt = true);
bool HasProtectionOverrides();
void ResetAllPageProtections();
uint64_t GetProtectionEpoch();
struct ProtSpan {
    uint64_t Start = 0;
    uint64_t End = 0;
    uint32_t Perms = UC_PROT_ALL;
};
bool CollectProtRangesSince(uint64_t& InOutSeenEpoch, std::vector<ProtSpan>& OutSpans, bool& OutNeedsFullRefresh);
bool SyncEngineProtections(uc_engine* Uc, uint64_t& InOutSeenEpoch, uint64_t CurrentPc = 0);
void ApplyProtectionOverridesToNewEngine(uc_engine* Uc, uint64_t RegionBase, uint64_t RegionSize);
void ApplyAllProtectionOverridesToNewEngine(uc_engine* Uc);
void ExportPoolMetadata(std::ostream& Out, uint32_t& OutCount);
bool ImportPoolMetadata(std::istream& In, uint32_t ExpectedCount);

} // namespace UnicornMem
