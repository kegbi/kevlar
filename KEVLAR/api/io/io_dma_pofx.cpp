#include "include/common.h"
#include "api/io/io_dma_pofx.h"
#include "api/mm/mm_mdl.h"
#include "api/mm/mm_pool.h"
#include "api/mm/mm_virtual.h"
#include "host/providers/provider.h"

#include <algorithm>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <type_traits>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr NTSTATUS kStatusSuccess          = (NTSTATUS)0x00000000L;
constexpr NTSTATUS kStatusUnsuccessful     = (NTSTATUS)0xC0000001L;
constexpr NTSTATUS kStatusInvalidParameter = (NTSTATUS)0xC000000DL;
constexpr NTSTATUS kStatusBufferTooSmall   = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusInsufficientRes  = (NTSTATUS)0xC000009AL;

constexpr uint8_t  kIrqlPassiveLevel       = 0u;
constexpr uint8_t  kIrqlDispatchLevel      = 2u;
constexpr uint8_t  kDefaultSyncIrql        = 6u;
constexpr uint8_t  kMinSyncIrql            = 3u;
constexpr uint8_t  kMaxSyncIrql            = 12u;
constexpr uint64_t kKintSyncIrqlOffset     = 0x5Du;
constexpr uint64_t kPdoAlignmentOffset     = 0x98u;
constexpr uint64_t kMaxCommonBufferBytes   = 64ULL * 1024ULL * 1024ULL;
constexpr uint64_t kMaxDmaMapRegBytes      = 0x1000ULL;
constexpr uint32_t kDefaultMapRegisters    = 64u;
constexpr uint32_t kMaxMapRegisters        = 1024u;
constexpr uint32_t kMaxMdlHops             = 1024u;
constexpr uint32_t kMaxSgElements          = 4096u;
constexpr uint32_t kMaxPoFxComponents      = 1024u;
constexpr uint32_t kMdlPagesLockedFlag     = 0x0002u;
constexpr uint64_t kSyntheticMapRegBase    = 0x00000000D0A00000ULL;
constexpr uint64_t kPoFxHandleBase         = 0x504F465800000001ULL;

constexpr uint32_t kIoAllocKeepObject      = 1u;
constexpr uint32_t kIoAllocDeallocObject   = 2u;
constexpr uint32_t kIoAllocDeallocKeepRegs = 3u;

#pragma pack(push, 8)
struct GuestDmaAdapter {
    uint16_t Version, Size;
    uint32_t Reserved;
    uint64_t DmaOperations;
};
struct GuestDmaOperations {
    uint32_t Size, Reserved;
    uint64_t PutDmaAdapter, AllocateCommonBuffer, FreeCommonBuffer, AllocateAdapterChannel;
    uint64_t FlushAdapterBuffers, FreeAdapterChannel, FreeMapRegisters, MapTransfer;
    uint64_t GetDmaAlignment, ReadDmaCounter, GetScatterGatherList, PutScatterGatherList;
    uint64_t CalculateScatterGatherList, BuildScatterGatherList, BuildMdlFromScatterGatherList;
};
struct GuestScatterGatherElement {
    uint64_t Address;
    uint32_t Length, Reserved;
    uint64_t Reserved1;
};
struct GuestScatterGatherListHdr {
    uint32_t NumberOfElements, Padding;
    uint64_t Reserved;
};
struct GuestPoFxDeviceV1 {
    uint32_t Version, ComponentCount;
    uint64_t ComponentActiveConditionCallback, ComponentIdleConditionCallback;
    uint64_t ComponentIdleStateCallback, DevicePowerRequiredCallback;
    uint64_t DevicePowerNotRequiredCallback, PowerControlCallback, DeviceContext;
};
#pragma pack(pop)

static_assert(sizeof(GuestDmaAdapter) == 0x10, "_DMA_ADAPTER size mismatch");
static_assert(sizeof(GuestDmaOperations) == 0x80, "_DMA_OPERATIONS size mismatch");
static_assert(sizeof(GuestScatterGatherElement) == 0x18, "_SCATTER_GATHER_ELEMENT size mismatch");
static_assert(sizeof(GuestScatterGatherListHdr) == 0x10, "_SCATTER_GATHER_LIST header size mismatch");
static_assert(sizeof(GuestPoFxDeviceV1) == 0x40, "_PO_FX_DEVICE_V1 size mismatch");

struct DmaAdapterState {
    uint64_t PdoUc = 0;
    uint32_t MaxLength = 0x10000u, MapRegisters = kDefaultMapRegisters, AlignmentBytes = 1u;
    bool Dma32Bit = true, Dma64Bit = false, ChannelHeld = false, MapRegistersHeld = false;
};
struct CommonBufferState { uint32_t Length = 0; uint64_t LogicalAddress = 0; };
struct PoFxComponentState {
    uint32_t ActiveRefCount = 1u;
    bool IsActive = true;
    uint64_t Latency = 0, Residency = 0;
};
struct PoFxDeviceState {
    uint64_t PdoUc = 0;
    GuestPoFxDeviceV1 Callbacks{};
    std::vector<PoFxComponentState> Components;
    bool Started = false;
};

// Leaf mutexes: never nested, never held across InvokeGuestFunction, Allocate*, FreePool, Mm*, or Io*Mdl.
std::mutex gDmaMu;
uint64_t gSharedDmaOpsUc = 0;
std::unordered_map<uint64_t, DmaAdapterState> gDmaAdapters;
std::unordered_map<uint64_t, CommonBufferState> gCommonBuffers;
std::unordered_set<uint64_t> gOwnedSgLists;

std::mutex gPoFxMu;
uint64_t gNextPoFxHandle = kPoFxHandleBase;
std::unordered_map<uint64_t, PoFxDeviceState> gPoFxDevices;

uc_engine* ActiveUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

template <typename FnT>
uint64_t AllocTypedDmaSentinel(const char* Name, FnT Fn) {
    uint64_t Addr = UnicornEmu::AllocateSentinel(Name, (PVOID)Fn, false);
    if (Addr) {
        std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
        Provider::hook_return_widths[(PVOID)Fn] =
            Provider::Detail::FnReturnWidth<std::decay_t<FnT>>::value;
    }
    return Addr;
}

bool BuildSgElementsFromMdl(
    uc_engine* Uc, uint64_t MdlUc, uint64_t CurrentVa, uint32_t Length,
    std::vector<GuestScatterGatherElement>& OutElements, uint32_t& OutPagesSpanned) {
    OutElements.clear();
    OutPagesSpanned = 0;
    if (!Uc || !MdlUc) return false;

    uint64_t CurMdlUc = MdlUc, Remaining = Length;
    bool ApplyCurrentVa = (CurrentVa != 0), ComputeLengthFromMdl = (Length == 0);
    uint32_t PagesTotal = 0;

    for (uint32_t Hop = 0; Hop < kMaxMdlHops && CurMdlUc; ++Hop) {
        MDL MdlHdr{};
        if (!UnicornMem::ReadGuestBytes(Uc, CurMdlUc, &MdlHdr, sizeof(MdlHdr))) return false;
        uint64_t MdlStartVa = (uint64_t)MdlHdr.StartVa;
        uint64_t MdlByteOff = (uint64_t)MdlHdr.ByteOffset;
        uint64_t MdlByteCnt = (uint64_t)MdlHdr.ByteCount;
        uint64_t MdlVaBegin = MdlStartVa + MdlByteOff;

        uint64_t StartDelta = 0;
        if (ApplyCurrentVa) {
            if (CurrentVa >= MdlVaBegin && CurrentVa < MdlVaBegin + MdlByteCnt) {
                StartDelta = CurrentVa - MdlVaBegin;
                ApplyCurrentVa = false;
            } else if (MdlHdr.Next) {
                CurMdlUc = (uint64_t)MdlHdr.Next;
                continue;
            } else {
                ApplyCurrentVa = false;
            }
        }
        if (StartDelta >= MdlByteCnt) {
            CurMdlUc = (uint64_t)MdlHdr.Next;
            continue;
        }

        uint64_t UsableBytes = MdlByteCnt - StartDelta;
        uint64_t TakeBytes = ComputeLengthFromMdl ? UsableBytes : (std::min)(Remaining, UsableBytes);
        uint64_t TotalOff = MdlByteOff + StartDelta;
        uint64_t PfnCap = (MdlHdr.Size > sizeof(MDL)) ? (uint64_t)((MdlHdr.Size - sizeof(MDL)) / sizeof(uint64_t)) : 0ULL;

        while (TakeBytes > 0) {
            uint64_t PageIdx = TotalOff >> 12, PageOff = TotalOff & 0xFFFULL;
            uint64_t Chunk = (std::min)(TakeBytes, 0x1000ULL - PageOff);
            uint64_t Pfn = 0;
            if (PageIdx < PfnCap)
                UnicornMem::ReadGuestBytes(Uc, CurMdlUc + sizeof(MDL) + PageIdx * sizeof(uint64_t), &Pfn, sizeof(Pfn));
            uint64_t PhysBase = Pfn ? (Pfn << 12)
                : (MdlStartVa ? (h_MmGetPhysicalAddress(MdlStartVa + (PageIdx << 12)) & ~0xFFFULL) : 0ULL);
            if (!PhysBase) return false;

            uint64_t PhysAddr = PhysBase + PageOff;
            if (!OutElements.empty() &&
                OutElements.back().Address + OutElements.back().Length == PhysAddr &&
                OutElements.back().Length <= UINT32_MAX - (uint32_t)Chunk) {
                OutElements.back().Length += (uint32_t)Chunk;
            } else {
                if (OutElements.size() >= kMaxSgElements) return false;
                OutElements.push_back(GuestScatterGatherElement{ PhysAddr, (uint32_t)Chunk, 0, 0 });
            }
            ++PagesTotal;
            TotalOff += Chunk;
            TakeBytes -= Chunk;
            if (!ComputeLengthFromMdl) Remaining -= Chunk;
        }
        if (!ComputeLengthFromMdl && Remaining == 0) break;
        CurMdlUc = (uint64_t)MdlHdr.Next;
    }

    if (OutElements.empty()) return false;
    OutPagesSpanned = PagesTotal ? PagesTotal : 1u;
    return true;
}

bool WriteSgListBuffer(uc_engine* Uc, uint64_t BufferUc, const std::vector<GuestScatterGatherElement>& Elements) {
    GuestScatterGatherListHdr Hdr{ (uint32_t)Elements.size(), 0, 0 };
    if (!UnicornMem::WriteGuestBytes(Uc, BufferUc, &Hdr, sizeof(Hdr))) return false;
    return UnicornMem::WriteGuestBytes(Uc, BufferUc + sizeof(Hdr), Elements.data(), Elements.size() * sizeof(GuestScatterGatherElement));
}

void dma_PutDmaAdapter(uint64_t DmaAdapter) {
    if (!DmaAdapter) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        Owned = (gDmaAdapters.erase(DmaAdapter) > 0);
    }
    if (Owned && UnicornMem::IsTracked(DmaAdapter)) {
        if (uc_engine* Uc = ActiveUc()) UnicornMem::FreePool(Uc, DmaAdapter);
    }
}

uint64_t dma_AllocateCommonBuffer(uint64_t DmaAdapter, uint32_t Length, uint64_t LogicalAddressPtr, uint8_t CacheEnabled) {
    (void)DmaAdapter;
    uc_engine* Uc = ActiveUc();
    if (!Uc || Length == 0 || Length > kMaxCommonBufferBytes || !LogicalAddressPtr) return 0;
    uint64_t ZeroPa = 0;
    if (!UnicornMem::WriteGuestBytes(Uc, LogicalAddressPtr, &ZeroPa, sizeof(ZeroPa))) return 0;
    PVOID Va = h_MmAllocateContiguousMemorySpecifyCache(Length, 0, 0xFFFFFFFFULL, 0, CacheEnabled ? 1u : 0u);
    if (!Va) return 0;
    uint64_t Pa = h_MmGetPhysicalAddress((uint64_t)Va);
    if (!Pa || !UnicornMem::WriteGuestBytes(Uc, LogicalAddressPtr, &Pa, sizeof(Pa))) {
        h_MmFreeContiguousMemory(Va);
        return 0;
    }
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        gCommonBuffers[(uint64_t)Va] = CommonBufferState{ Length, Pa };
    }
    return (uint64_t)Va;
}

void dma_FreeCommonBuffer(uint64_t DmaAdapter, uint32_t Length, uint64_t LogicalAddress, uint64_t VirtualAddress, uint8_t CacheEnabled) {
    (void)DmaAdapter; (void)Length; (void)LogicalAddress; (void)CacheEnabled;
    if (!VirtualAddress) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        Owned = (gCommonBuffers.erase(VirtualAddress) > 0);
    }
    if (Owned) h_MmFreeContiguousMemory((PVOID)VirtualAddress);
}

NTSTATUS dma_AllocateAdapterChannel(uint64_t DmaAdapter, uint64_t DeviceObject, uint32_t NumberOfMapRegisters, uint64_t ExecutionRoutine, uint64_t Context) {
    (void)NumberOfMapRegisters;
    if (!DmaAdapter || !ExecutionRoutine) return kStatusInvalidParameter;
    uint64_t OutAction = kIoAllocDeallocObject;
    if (!UnicornEmu::InvokeGuestFunction(ExecutionRoutine, DeviceObject, 0, kSyntheticMapRegBase, Context, 4, &OutAction, kIrqlDispatchLevel))
        return kStatusUnsuccessful;
    uint32_t Action = (uint32_t)(OutAction & 0xFFFFFFFFULL);
    std::lock_guard<std::mutex> Guard(gDmaMu);
    auto It = gDmaAdapters.find(DmaAdapter);
    if (It != gDmaAdapters.end()) {
        It->second.ChannelHeld = (Action == kIoAllocKeepObject);
        It->second.MapRegistersHeld = (Action == kIoAllocKeepObject || Action == kIoAllocDeallocKeepRegs);
    }
    return kStatusSuccess;
}

uint8_t dma_FlushAdapterBuffers(uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint8_t) { return 1u; }

void dma_FreeAdapterChannel(uint64_t DmaAdapter) {
    if (!DmaAdapter) return;
    std::lock_guard<std::mutex> Guard(gDmaMu);
    if (auto It = gDmaAdapters.find(DmaAdapter); It != gDmaAdapters.end()) {
        It->second.ChannelHeld = false;
        It->second.MapRegistersHeld = false;
    }
}

void dma_FreeMapRegisters(uint64_t DmaAdapter, uint64_t, uint32_t) {
    if (!DmaAdapter) return;
    std::lock_guard<std::mutex> Guard(gDmaMu);
    if (auto It = gDmaAdapters.find(DmaAdapter); It != gDmaAdapters.end())
        It->second.MapRegistersHeld = false;
}

uint64_t dma_MapTransfer(uint64_t, uint64_t Mdl, uint64_t, uint64_t CurrentVa, uint64_t LengthPtr, uint8_t) {
    uc_engine* Uc = ActiveUc();
    if (!Uc) return 0;
    uint32_t ReqLen = 0;
    if (LengthPtr) UnicornMem::ReadGuestBytes(Uc, LengthPtr, &ReqLen, sizeof(ReqLen));
    if (Mdl) {
        std::vector<GuestScatterGatherElement> Elems;
        uint32_t Pages = 0;
        if (BuildSgElementsFromMdl(Uc, Mdl, CurrentVa, ReqLen, Elems, Pages) && !Elems.empty()) {
            if (LengthPtr) UnicornMem::WriteGuestBytes(Uc, LengthPtr, &Elems[0].Length, sizeof(uint32_t));
            return Elems[0].Address;
        }
    }
    return CurrentVa ? h_MmGetPhysicalAddress(CurrentVa) : 0ULL;
}

uint32_t dma_GetDmaAlignment(uint64_t DmaAdapter) {
    std::lock_guard<std::mutex> Guard(gDmaMu);
    auto It = gDmaAdapters.find(DmaAdapter);
    return (It != gDmaAdapters.end() && It->second.AlignmentBytes != 0) ? It->second.AlignmentBytes : 1u;
}

uint32_t dma_ReadDmaCounter(uint64_t) { return 0u; }

NTSTATUS dma_CalculateScatterGatherList(uint64_t, uint64_t Mdl, uint64_t CurrentVa, uint32_t Length, uint64_t SgSizePtr, uint64_t MapRegsPtr) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !Mdl || !SgSizePtr) return kStatusInvalidParameter;
    std::vector<GuestScatterGatherElement> Elems;
    uint32_t Pages = 0;
    if (!BuildSgElementsFromMdl(Uc, Mdl, CurrentVa, Length, Elems, Pages)) return kStatusInvalidParameter;
    uint32_t SgBytes32 = (uint32_t)(sizeof(GuestScatterGatherListHdr) + Elems.size() * sizeof(GuestScatterGatherElement));
    if (!UnicornMem::WriteGuestBytes(Uc, SgSizePtr, &SgBytes32, sizeof(SgBytes32))) return kStatusInvalidParameter;
    if (MapRegsPtr && !UnicornMem::WriteGuestBytes(Uc, MapRegsPtr, &Pages, sizeof(Pages))) return kStatusInvalidParameter;
    return kStatusSuccess;
}

NTSTATUS dma_GetScatterGatherList(uint64_t, uint64_t DeviceObject, uint64_t Mdl, uint64_t CurrentVa, uint32_t Length, uint64_t ExecutionRoutine, uint64_t Context, uint8_t) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !Mdl || !ExecutionRoutine) return kStatusInvalidParameter;
    std::vector<GuestScatterGatherElement> Elems;
    uint32_t Pages = 0;
    if (!BuildSgElementsFromMdl(Uc, Mdl, CurrentVa, Length, Elems, Pages)) return kStatusInvalidParameter;
    size_t SgBytes = sizeof(GuestScatterGatherListHdr) + Elems.size() * sizeof(GuestScatterGatherElement);
    uint64_t SgListUc = UnicornMem::AllocatePoolWithTag(Uc, SgBytes, 'lGsD');
    if (!SgListUc) return kStatusInsufficientRes;
    if (!WriteSgListBuffer(Uc, SgListUc, Elems)) {
        UnicornMem::FreePool(Uc, SgListUc);
        return kStatusUnsuccessful;
    }
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        gOwnedSgLists.insert(SgListUc);
    }
    if (!UnicornEmu::InvokeGuestFunction(ExecutionRoutine, DeviceObject, 0, SgListUc, Context, 4, nullptr, kIrqlDispatchLevel)) {
        bool ShouldFree = false;
        {
            std::lock_guard<std::mutex> Guard(gDmaMu);
            ShouldFree = (gOwnedSgLists.erase(SgListUc) > 0);
        }
        if (ShouldFree) UnicornMem::FreePool(Uc, SgListUc);
        return kStatusUnsuccessful;
    }
    return kStatusSuccess;
}

NTSTATUS dma_BuildScatterGatherList(uint64_t, uint64_t DeviceObject, uint64_t Mdl, uint64_t CurrentVa, uint32_t Length, uint64_t ExecutionRoutine, uint64_t Context, uint8_t, uint64_t SgBuffer, uint32_t SgLength) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !Mdl || !ExecutionRoutine || !SgBuffer) return kStatusInvalidParameter;
    std::vector<GuestScatterGatherElement> Elems;
    uint32_t Pages = 0;
    if (!BuildSgElementsFromMdl(Uc, Mdl, CurrentVa, Length, Elems, Pages)) return kStatusInvalidParameter;
    size_t SgBytes = sizeof(GuestScatterGatherListHdr) + Elems.size() * sizeof(GuestScatterGatherElement);
    if (SgLength < SgBytes) return kStatusBufferTooSmall;
    if (!WriteSgListBuffer(Uc, SgBuffer, Elems)) return kStatusUnsuccessful;
    return UnicornEmu::InvokeGuestFunction(ExecutionRoutine, DeviceObject, 0, SgBuffer, Context, 4, nullptr, kIrqlDispatchLevel)
        ? kStatusSuccess : kStatusUnsuccessful;
}

void dma_PutScatterGatherList(uint64_t, uint64_t ScatterGather, uint8_t) {
    if (!ScatterGather) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        Owned = (gOwnedSgLists.erase(ScatterGather) > 0);
    }
    if (Owned) {
        if (uc_engine* Uc = ActiveUc()) UnicornMem::FreePool(Uc, ScatterGather);
    }
}

NTSTATUS dma_BuildMdlFromScatterGatherList(uint64_t, uint64_t ScatterGather, uint64_t OriginalMdl, uint64_t TargetMdlPtr) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !ScatterGather || !OriginalMdl || !TargetMdlPtr) return kStatusInvalidParameter;
    GuestScatterGatherListHdr Hdr{};
    if (!UnicornMem::ReadGuestBytes(Uc, ScatterGather, &Hdr, sizeof(Hdr)) || Hdr.NumberOfElements == 0 || Hdr.NumberOfElements > kMaxSgElements)
        return kStatusInvalidParameter;
    std::vector<GuestScatterGatherElement> Elems(Hdr.NumberOfElements);
    if (!UnicornMem::ReadGuestBytes(Uc, ScatterGather + sizeof(Hdr), Elems.data(), Elems.size() * sizeof(GuestScatterGatherElement)))
        return kStatusInvalidParameter;
    MDL OrigHdr{};
    if (!UnicornMem::ReadGuestBytes(Uc, OriginalMdl, &OrigHdr, sizeof(OrigHdr))) return kStatusInvalidParameter;

    uint64_t TotalLen = 0;
    std::vector<uint64_t> Pfns;
    for (const auto& E : Elems) {
        if (E.Length == 0 || TotalLen + E.Length < TotalLen) return kStatusInvalidParameter;
        TotalLen += E.Length;
        for (uint64_t Cur = E.Address, Rem = E.Length; Rem > 0;) {
            if (Pfns.size() >= kMaxSgElements) return kStatusInvalidParameter;
            uint64_t Chunk = (std::min)(Rem, 0x1000ULL - (Cur & 0xFFFULL));
            Pfns.push_back(Cur >> 12);
            Cur += Chunk;
            Rem -= Chunk;
        }
    }
    if (TotalLen > 0x7FFFFFFFULL) return kStatusInvalidParameter;

    uint64_t TargetMdlUc = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, TargetMdlPtr, &TargetMdlUc, sizeof(TargetMdlUc))) return kStatusInvalidParameter;
    bool Allocated = false;
    if (!TargetMdlUc) {
        PMDL NewMdl = h_IoAllocateMdl((PVOID)((uint64_t)OrigHdr.StartVa + OrigHdr.ByteOffset), (ULONG)TotalLen, FALSE, FALSE, nullptr);
        if (!NewMdl) return kStatusInsufficientRes;
        TargetMdlUc = (uint64_t)NewMdl;
        Allocated = true;
    }

    MDL DstHdr{};
    if (!UnicornMem::ReadGuestBytes(Uc, TargetMdlUc, &DstHdr, sizeof(DstHdr))) {
        if (Allocated) h_IoFreeMdl((PMDL)TargetMdlUc);
        return kStatusInvalidParameter;
    }
    uint64_t PfnCap = (DstHdr.Size > sizeof(MDL)) ? (uint64_t)((DstHdr.Size - sizeof(MDL)) / sizeof(uint64_t)) : 0ULL;
    if (PfnCap < Pfns.size()) {
        if (Allocated) h_IoFreeMdl((PMDL)TargetMdlUc);
        return kStatusBufferTooSmall;
    }
    DstHdr.MdlFlags |= (USHORT)kMdlPagesLockedFlag;
    DstHdr.ByteCount = (ULONG)TotalLen;
    if (!UnicornMem::WriteGuestBytes(Uc, TargetMdlUc, &DstHdr, sizeof(DstHdr)) ||
        !UnicornMem::WriteGuestBytes(Uc, TargetMdlUc + sizeof(MDL), Pfns.data(), Pfns.size() * sizeof(uint64_t)) ||
        !UnicornMem::WriteGuestBytes(Uc, TargetMdlPtr, &TargetMdlUc, sizeof(TargetMdlUc))) {
        if (Allocated) h_IoFreeMdl((PMDL)TargetMdlUc);
        return kStatusUnsuccessful;
    }
    return kStatusSuccess;
}

uint64_t EnsureSharedDmaOps(uc_engine* Uc) {
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        if (gSharedDmaOpsUc) return gSharedDmaOpsUc;
    }
    if (!Uc) return 0;
    GuestDmaOperations Ops{};
    Ops.Size = sizeof(GuestDmaOperations);
    Ops.PutDmaAdapter = AllocTypedDmaSentinel("DmaOps::PutDmaAdapter", &dma_PutDmaAdapter);
    Ops.AllocateCommonBuffer = AllocTypedDmaSentinel("DmaOps::AllocateCommonBuffer", &dma_AllocateCommonBuffer);
    Ops.FreeCommonBuffer = AllocTypedDmaSentinel("DmaOps::FreeCommonBuffer", &dma_FreeCommonBuffer);
    Ops.AllocateAdapterChannel = AllocTypedDmaSentinel("DmaOps::AllocateAdapterChannel", &dma_AllocateAdapterChannel);
    Ops.FlushAdapterBuffers = AllocTypedDmaSentinel("DmaOps::FlushAdapterBuffers", &dma_FlushAdapterBuffers);
    Ops.FreeAdapterChannel = AllocTypedDmaSentinel("DmaOps::FreeAdapterChannel", &dma_FreeAdapterChannel);
    Ops.FreeMapRegisters = AllocTypedDmaSentinel("DmaOps::FreeMapRegisters", &dma_FreeMapRegisters);
    Ops.MapTransfer = AllocTypedDmaSentinel("DmaOps::MapTransfer", &dma_MapTransfer);
    Ops.GetDmaAlignment = AllocTypedDmaSentinel("DmaOps::GetDmaAlignment", &dma_GetDmaAlignment);
    Ops.ReadDmaCounter = AllocTypedDmaSentinel("DmaOps::ReadDmaCounter", &dma_ReadDmaCounter);
    Ops.GetScatterGatherList = AllocTypedDmaSentinel("DmaOps::GetScatterGatherList", &dma_GetScatterGatherList);
    Ops.PutScatterGatherList = AllocTypedDmaSentinel("DmaOps::PutScatterGatherList", &dma_PutScatterGatherList);
    Ops.CalculateScatterGatherList = AllocTypedDmaSentinel("DmaOps::CalculateScatterGatherList", &dma_CalculateScatterGatherList);
    Ops.BuildScatterGatherList = AllocTypedDmaSentinel("DmaOps::BuildScatterGatherList", &dma_BuildScatterGatherList);
    Ops.BuildMdlFromScatterGatherList = AllocTypedDmaSentinel("DmaOps::BuildMdlFromScatterGatherList", &dma_BuildMdlFromScatterGatherList);
    if (!Ops.PutDmaAdapter || !Ops.AllocateCommonBuffer || !Ops.FreeCommonBuffer || !Ops.AllocateAdapterChannel ||
        !Ops.FlushAdapterBuffers || !Ops.FreeAdapterChannel || !Ops.FreeMapRegisters || !Ops.MapTransfer ||
        !Ops.GetDmaAlignment || !Ops.ReadDmaCounter || !Ops.GetScatterGatherList || !Ops.PutScatterGatherList ||
        !Ops.CalculateScatterGatherList || !Ops.BuildScatterGatherList || !Ops.BuildMdlFromScatterGatherList)
        return 0;

    uint64_t OpsUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(GuestDmaOperations), 'oAmD');
    if (!OpsUc) return 0;
    if (!UnicornMem::WriteGuestBytes(Uc, OpsUc, &Ops, sizeof(Ops))) {
        UnicornMem::FreePool(Uc, OpsUc);
        return 0;
    }
    uint64_t Dup = 0, Result = OpsUc;
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        if (gSharedDmaOpsUc) { Result = gSharedDmaOpsUc; Dup = OpsUc; }
        else gSharedDmaOpsUc = OpsUc;
    }
    if (Dup) UnicornMem::FreePool(Uc, Dup);
    return Result;
}

uint64_t h_IoGetDmaAdapter(uint64_t Pdo, uint64_t DeviceDescriptionPtr, uint64_t NumberOfMapRegistersPtr) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !DeviceDescriptionPtr || !NumberOfMapRegistersPtr) return 0;
    uint8_t Desc[0x28] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, DeviceDescriptionPtr, Desc, sizeof(Desc))) return 0;
    bool Dma32 = (Desc[0x08] != 0), Dma64 = (Desc[0x0B] != 0);
    uint32_t MaxLen = 0;
    memcpy(&MaxLen, Desc + 0x20, sizeof(MaxLen));

    uint32_t MapRegs = kDefaultMapRegisters;
    if (MaxLen > 0) {
        uint64_t Calc = ((uint64_t)MaxLen + (kMaxDmaMapRegBytes - 1ULL)) / kMaxDmaMapRegBytes + 1ULL;
        MapRegs = (uint32_t)std::clamp<uint64_t>(Calc, 1ULL, kMaxMapRegisters);
    }
    if (!UnicornMem::WriteGuestBytes(Uc, NumberOfMapRegistersPtr, &MapRegs, sizeof(MapRegs))) return 0;

    uint32_t AlignBytes = 1u;
    uint32_t AlignReq = 0;
    if (Pdo && UnicornMem::ReadGuestBytes(Uc, Pdo + kPdoAlignmentOffset, &AlignReq, sizeof(AlignReq))) {
        uint64_t Cand = (uint64_t)AlignReq + 1ULL;
        if (Cand >= 1ULL && Cand <= 0x10000ULL) AlignBytes = (uint32_t)Cand;
    }
    uint64_t OpsUc = EnsureSharedDmaOps(Uc);
    if (!OpsUc) return 0;
    uint64_t AdapterUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(GuestDmaAdapter), 'aAmD');
    if (!AdapterUc) return 0;
    GuestDmaAdapter Adapter{ 1u, sizeof(GuestDmaAdapter), 0, OpsUc };
    if (!UnicornMem::WriteGuestBytes(Uc, AdapterUc, &Adapter, sizeof(Adapter))) {
        UnicornMem::FreePool(Uc, AdapterUc);
        return 0;
    }
    std::lock_guard<std::mutex> Guard(gDmaMu);
    gDmaAdapters[AdapterUc] = DmaAdapterState{ Pdo, MaxLen ? MaxLen : 0x10000u, MapRegs, AlignBytes, Dma32, Dma64, false, false };
    return AdapterUc;
}

void h_KeFlushIoBuffers(uint64_t, uint8_t, uint8_t) {}

uint8_t h_KeSynchronizeExecution(uint64_t Interrupt, uint64_t SynchronizeRoutine, uint64_t SynchronizeContext) {
    if (!SynchronizeRoutine) return 0u;
    uint8_t SyncIrql = kDefaultSyncIrql, RawIrql = 0;
    if (Interrupt && ActiveUc() && UnicornMem::ReadGuestBytes(ActiveUc(), Interrupt + kKintSyncIrqlOffset, &RawIrql, sizeof(RawIrql)) && RawIrql != 0)
        SyncIrql = std::clamp<uint8_t>(RawIrql, kMinSyncIrql, kMaxSyncIrql);
    uint64_t OutRax = 0;
    bool Ok = UnicornEmu::InvokeGuestFunction(SynchronizeRoutine, SynchronizeContext, 0, 0, 0, 1, &OutRax, SyncIrql);
    return (Ok && (OutRax & 0xFFULL) != 0) ? 1u : 0u;
}

NTSTATUS h_PoFxRegisterDevice(uint64_t Pdo, uint64_t PoFxDevicePtr, uint64_t HandleOutPtr) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !Pdo || !PoFxDevicePtr || !HandleOutPtr) return kStatusInvalidParameter;
    GuestPoFxDeviceV1 Dev{};
    if (!UnicornMem::ReadGuestBytes(Uc, PoFxDevicePtr, &Dev, sizeof(Dev))) return kStatusInvalidParameter;
    if (Dev.Version < 1u || Dev.Version > 3u || Dev.ComponentCount < 1u || Dev.ComponentCount > kMaxPoFxComponents)
        return kStatusInvalidParameter;
    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> Guard(gPoFxMu);
        Handle = gNextPoFxHandle++;
        PoFxDeviceState State{ Pdo, Dev, std::vector<PoFxComponentState>(Dev.ComponentCount), false };
        gPoFxDevices.emplace(Handle, std::move(State));
    }
    if (!UnicornMem::WriteGuestBytes(Uc, HandleOutPtr, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> Guard(gPoFxMu);
        gPoFxDevices.erase(Handle);
        return kStatusInvalidParameter;
    }
    return kStatusSuccess;
}

void h_PoFxUnregisterDevice(uint64_t Handle) {
    if (!Handle) return;
    std::lock_guard<std::mutex> Guard(gPoFxMu);
    gPoFxDevices.erase(Handle);
}

void h_PoFxStartDevicePowerManagement(uint64_t Handle) {
    uint64_t Cb = 0, Ctx = 0;
    {
        std::lock_guard<std::mutex> Guard(gPoFxMu);
        auto It = gPoFxDevices.find(Handle);
        if (It == gPoFxDevices.end()) return;
        It->second.Started = true;
        Cb = It->second.Callbacks.DevicePowerRequiredCallback;
        Ctx = It->second.Callbacks.DeviceContext;
    }
    if (Cb) UnicornEmu::InvokeGuestFunction(Cb, Ctx, 0, 0, 0, 1, nullptr, kIrqlPassiveLevel);
}

void h_PoFxActivateComponent(uint64_t Handle, uint32_t Component, uint32_t) {
    uint64_t Cb = 0, Ctx = 0;
    {
        std::lock_guard<std::mutex> Guard(gPoFxMu);
        auto It = gPoFxDevices.find(Handle);
        if (It == gPoFxDevices.end() || Component >= It->second.Components.size()) return;
        auto& Comp = It->second.Components[Component];
        if (Comp.ActiveRefCount == UINT32_MAX) return;
        if (Comp.ActiveRefCount++ == 0u) {
            Comp.IsActive = true;
            Cb = It->second.Callbacks.ComponentActiveConditionCallback;
            Ctx = It->second.Callbacks.DeviceContext;
        }
    }
    if (Cb) UnicornEmu::InvokeGuestFunction(Cb, Ctx, Component, 0, 0, 2, nullptr, kIrqlDispatchLevel);
}

void h_PoFxIdleComponent(uint64_t Handle, uint32_t Component, uint32_t) {
    uint64_t Cb = 0, Ctx = 0;
    {
        std::lock_guard<std::mutex> Guard(gPoFxMu);
        auto It = gPoFxDevices.find(Handle);
        if (It == gPoFxDevices.end() || Component >= It->second.Components.size()) return;
        auto& Comp = It->second.Components[Component];
        if (Comp.ActiveRefCount == 0u) return;
        if (--Comp.ActiveRefCount == 0u) {
            Comp.IsActive = false;
            Cb = It->second.Callbacks.ComponentIdleConditionCallback;
            Ctx = It->second.Callbacks.DeviceContext;
        }
    }
    if (Cb) UnicornEmu::InvokeGuestFunction(Cb, Ctx, Component, 0, 0, 2, nullptr, kIrqlDispatchLevel);
}

void h_PoFxCompleteIdleCondition(uint64_t Handle, uint32_t Component) {
    std::lock_guard<std::mutex> Guard(gPoFxMu);
    (void)Component;
    (void)gPoFxDevices.find(Handle);
}

void h_PoFxCompleteIdleState(uint64_t Handle, uint32_t Component) {
    std::lock_guard<std::mutex> Guard(gPoFxMu);
    (void)Component;
    (void)gPoFxDevices.find(Handle);
}

void h_PoFxSetComponentLatency(uint64_t Handle, uint32_t Component, uint64_t Latency) {
    std::lock_guard<std::mutex> Guard(gPoFxMu);
    auto It = gPoFxDevices.find(Handle);
    if (It != gPoFxDevices.end() && Component < It->second.Components.size())
        It->second.Components[Component].Latency = Latency;
}

void h_PoFxSetComponentResidency(uint64_t Handle, uint32_t Component, uint64_t Residency) {
    std::lock_guard<std::mutex> Guard(gPoFxMu);
    auto It = gPoFxDevices.find(Handle);
    if (It != gPoFxDevices.end() && Component < It->second.Components.size())
        It->second.Components[Component].Residency = Residency;
}

void h_PoFxReportDevicePoweredOn(uint64_t Handle) {
    std::lock_guard<std::mutex> Guard(gPoFxMu);
    (void)gPoFxDevices.find(Handle);
}

} // namespace

namespace IoDmaPoFx {

void RegisterExports() {
    Provider::AddFuncImpl("IoGetDmaAdapter", h_IoGetDmaAdapter);
    Provider::AddFuncImpl("KeFlushIoBuffers", h_KeFlushIoBuffers);
    Provider::AddFuncImpl("KeSynchronizeExecution", h_KeSynchronizeExecution);
    Provider::AddFuncImpl("PoFxRegisterDevice", h_PoFxRegisterDevice);
    Provider::AddFuncImpl("PoFxUnregisterDevice", h_PoFxUnregisterDevice);
    Provider::AddFuncImpl("PoFxStartDevicePowerManagement", h_PoFxStartDevicePowerManagement);
    Provider::AddFuncImpl("PoFxActivateComponent", h_PoFxActivateComponent);
    Provider::AddFuncImpl("PoFxIdleComponent", h_PoFxIdleComponent);
    Provider::AddFuncImpl("PoFxCompleteIdleCondition", h_PoFxCompleteIdleCondition);
    Provider::AddFuncImpl("PoFxCompleteIdleState", h_PoFxCompleteIdleState);
    Provider::AddFuncImpl("PoFxSetComponentLatency", h_PoFxSetComponentLatency);
    Provider::AddFuncImpl("PoFxSetComponentResidency", h_PoFxSetComponentResidency);
    Provider::AddFuncImpl("PoFxReportDevicePoweredOn", h_PoFxReportDevicePoweredOn);
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gDmaMu);
        gDmaAdapters.clear();
        gCommonBuffers.clear();
        gOwnedSgLists.clear();
        gSharedDmaOpsUc = 0;
    }
    {
        std::lock_guard<std::mutex> Guard(gPoFxMu);
        gPoFxDevices.clear();
        gNextPoFxHandle = kPoFxHandleBase;
    }
}

} // namespace IoDmaPoFx
