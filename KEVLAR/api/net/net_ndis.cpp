#include "api/net/net_ndis.h"
#include "api/io/io_device.h"
#include "api/mm/mm_mdl.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "host/providers/provider.h"
#include "include/common.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace NetNdis {
namespace {

constexpr uint32_t kNdisStatusSuccess = 0x00000000u;
constexpr uint32_t kNdisStatusPending = 0x00000103u;
constexpr uint32_t kNdisStatusFailure = 0xC0000001u;
constexpr uint32_t kNdisStatusResources = 0xC000009Au;
constexpr uint32_t kNdisStatusInvalidParam = 0xC000000Du;
constexpr uint32_t kNdisStatusNotSupported = 0xC00000BBu;
constexpr uint32_t kNdisVersion650 = 0x00060050u;

constexpr size_t kNblSize = 0xB0u;
constexpr size_t kNbSize = 0xB8u;
constexpr size_t kNblCtxHeaderSize = 0x20u; // NET_BUFFER_LIST_CONTEXT header (Next, Size, Offset)

// WDK x64 NET_BUFFER_LIST offsets
constexpr size_t kNblOffNext = 0x00u;
constexpr size_t kNblOffFirstNb = 0x08u;
constexpr size_t kNblOffContext = 0x10u;
constexpr size_t kNblOffPoolHandle = 0x20u;
constexpr size_t kNblOffStatus = 0x60u;

// WDK x64 NET_BUFFER offsets
constexpr size_t kNbOffCurrentMdl = 0x08u;
constexpr size_t kNbOffCurrentMdlOffset = 0x10u;
constexpr size_t kNbOffDataLength = 0x18u;
constexpr size_t kNbOffMdlChain = 0x20u;
constexpr size_t kNbOffDataOffset = 0x28u;

struct NdisPoolInfo {
    uint64_t PoolHandleUc = 0;
    uint32_t PoolTag = 0;
    uint16_t ContextSize = 0;
    uint32_t DataSize = 0;
    bool AllocNetBuffer = false;
};

struct NdisRegInfo {
    uint64_t HandleUc = 0;
    uint64_t DriverObjUc = 0;
    uint64_t ContextUc = 0;
    uint64_t Kind = 0; // 1=Protocol, 2=Filter, 3=Miniport, 4=Adapter, 5=Dma, 6=Device, 7=WorkItem
};

struct NdisNblTrack {
    uint64_t NblUc = 0;
    uint64_t NbUc = 0;
    uint64_t MdlUc = 0;
    uint64_t DataUc = 0;
    std::vector<uint64_t> ExtraContextsUc;
};

struct NdisMemTrack {
    uint64_t Size = 0;
    uint32_t Tag = 0;
};

struct NdisEventState {
    bool Signaled = false;
};

std::mutex gNdisMu;
uint64_t gNextHandle = 0x4E44490000000001ULL;
std::unordered_map<uint64_t, NdisRegInfo> gRegistrations;
std::unordered_map<uint64_t, NdisPoolInfo> gNblPools;
std::unordered_map<uint64_t, NdisNblTrack> gOwnedNbls;
std::unordered_map<uint64_t, NdisMemTrack> gOwnedAllocs;
std::unordered_map<uint64_t, NdisEventState> gEvents;
std::unordered_set<uint64_t> gRwLocks;
std::unordered_map<uint64_t, uint64_t> gDeviceHandles; // handle -> devObjUc

uc_engine* CurUc() {
    auto* U = UnicornThread::GetCurrentEngine();
    return U ? U : UnicornEmu::PrimaryEngine;
}

uint64_t AllocHandleLocked(uint64_t Kind, uint64_t DrvUc = 0, uint64_t CtxUc = 0) {
    uint64_t H = gNextHandle;
    gNextHandle += 8ULL;
    gRegistrations[H] = { H, DrvUc, CtxUc, Kind };
    return H;
}

bool WriteU64(uint64_t GuestPtr, uint64_t Val) {
    if (!GuestPtr) return false;
    auto* U = CurUc();
    if (!U) return false;
    return UnicornMem::WriteGuestBytes(U, GuestPtr, &Val, sizeof(Val));
}

void SafeFreeGuest(uint64_t Addr) {
    if (!Addr) return;
    auto* U = CurUc();
    if (U && UnicornMem::IsTracked(Addr)) {
        UnicornMem::FreePool(U, Addr);
    }
}

void AddNdisExport(const char* Name, PVOID Fn) {
    Provider::AddFuncImpl(Name, Fn);
    std::string Qual = std::string("ndis.sys!") + Name;
    Provider::AddFuncImpl(Qual.c_str(), Fn);
}

// ---------- Lifecycle / Registration (8) ----------

uint32_t h_NdisRegisterProtocolDriver(uint64_t ProtocolDriverContext, uint64_t ProtocolCharacteristics, uint64_t OutHandlePtr) {
    if (!ProtocolCharacteristics || !OutHandlePtr) return kNdisStatusInvalidParam;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        H = AllocHandleLocked(1u, 0, ProtocolDriverContext);
    }
    if (!WriteU64(OutHandlePtr, H)) return kNdisStatusInvalidParam;
    Logger::Log("{GRN}\tNdisRegisterProtocolDriver: ctx=0x%llx -> handle=0x%llx{RESET}\n", ProtocolDriverContext, H);
    return kNdisStatusSuccess;
}

void h_NdisDeregisterProtocolDriver(uint64_t NdisProtocolHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.erase(NdisProtocolHandle);
}

uint32_t h_NdisFRegisterFilterDriver(uint64_t DriverObject, uint64_t FilterDriverContext, uint64_t FilterDriverChars, uint64_t OutHandlePtr) {
    if (!FilterDriverChars || !OutHandlePtr) return kNdisStatusInvalidParam;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        H = AllocHandleLocked(2u, DriverObject, FilterDriverContext);
    }
    if (!WriteU64(OutHandlePtr, H)) return kNdisStatusInvalidParam;
    Logger::Log("{GRN}\tNdisFRegisterFilterDriver: drv=0x%llx ctx=0x%llx -> handle=0x%llx{RESET}\n",
        DriverObject, FilterDriverContext, H);
    return kNdisStatusSuccess;
}

void h_NdisFDeregisterFilterDriver(uint64_t NdisFilterDriverHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.erase(NdisFilterDriverHandle);
}

uint32_t h_NdisMRegisterMiniportDriver(uint64_t DriverObject, uint64_t RegistryPath, uint64_t MiniportDriverContext, uint64_t MiniportChars, uint64_t OutHandlePtr) {
    (void)RegistryPath;
    if (!MiniportChars || !OutHandlePtr) return kNdisStatusInvalidParam;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        H = AllocHandleLocked(3u, DriverObject, MiniportDriverContext);
    }
    if (!WriteU64(OutHandlePtr, H)) return kNdisStatusInvalidParam;
    Logger::Log("{GRN}\tNdisMRegisterMiniportDriver: drv=0x%llx -> handle=0x%llx{RESET}\n", DriverObject, H);
    return kNdisStatusSuccess;
}

void h_NdisMDeregisterMiniportDriver(uint64_t NdisMiniportDriverHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.erase(NdisMiniportDriverHandle);
}

uint32_t h_NdisOpenAdapterEx(uint64_t ProtocolHandle, uint64_t BindingContext, uint64_t OpenParams, uint64_t BindContext, uint64_t OutBindingHandlePtr) {
    (void)ProtocolHandle; (void)BindContext;
    if (!OpenParams || !OutBindingHandlePtr) return kNdisStatusInvalidParam;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        H = AllocHandleLocked(4u, 0, BindingContext);
    }
    if (!WriteU64(OutBindingHandlePtr, H)) return kNdisStatusInvalidParam;
    return kNdisStatusSuccess;
}

uint32_t h_NdisCloseAdapterEx(uint64_t NdisBindingHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.erase(NdisBindingHandle);
    return kNdisStatusSuccess;
}

// ---------- Attributes / Version / OID (4) ----------

uint32_t h_NdisMSetMiniportAttributes(uint64_t NdisMiniportAdapterHandle, uint64_t MiniportAttributes) {
    (void)NdisMiniportAdapterHandle;
    return MiniportAttributes ? kNdisStatusSuccess : kNdisStatusInvalidParam;
}

void h_NdisMIndicateStatusEx(uint64_t MiniportAdapterHandle, uint64_t StatusIndication) {
    (void)MiniportAdapterHandle; (void)StatusIndication;
}

uint32_t h_NdisGetVersion() {
    return kNdisVersion650;
}

uint32_t h_NdisOidRequest(uint64_t NdisBindingHandle, uint64_t OidRequest) {
    (void)NdisBindingHandle;
    if (!OidRequest) return kNdisStatusInvalidParam;
    return kNdisStatusNotSupported;
}

// ---------- NBL Datapath (5) ----------

void h_NdisSendNetBufferLists(uint64_t BindingHandle, uint64_t NetBufferLists, uint32_t PortNumber, uint32_t SendFlags) {
    (void)BindingHandle; (void)PortNumber; (void)SendFlags;
    auto* U = CurUc();
    if (!U) return;
    uint64_t Cur = NetBufferLists;
    for (int I = 0; Cur && I < 1024; ++I) {
        uint32_t St = kNdisStatusSuccess;
        UnicornMem::WriteGuestBytes(U, Cur + kNblOffStatus, &St, sizeof(St));
        uint64_t Next = 0;
        if (!UnicornMem::ReadGuestBytes(U, Cur + kNblOffNext, &Next, sizeof(Next))) break;
        Cur = Next;
    }
}

void h_NdisFSendNetBufferLists(uint64_t FilterHandle, uint64_t NetBufferLists, uint32_t PortNumber, uint32_t SendFlags) {
    h_NdisSendNetBufferLists(FilterHandle, NetBufferLists, PortNumber, SendFlags);
}

void h_NdisFSendNetBufferListsComplete(uint64_t FilterHandle, uint64_t NetBufferLists, uint32_t SendCompleteFlags) {
    (void)FilterHandle; (void)NetBufferLists; (void)SendCompleteFlags;
}

void h_NdisMSendNetBufferListsComplete(uint64_t MiniportHandle, uint64_t NetBufferLists, uint32_t SendCompleteFlags) {
    (void)MiniportHandle; (void)NetBufferLists; (void)SendCompleteFlags;
}

void h_NdisFReturnNetBufferLists(uint64_t FilterHandle, uint64_t NetBufferLists, uint32_t ReturnFlags) {
    (void)FilterHandle; (void)NetBufferLists; (void)ReturnFlags;
}

// ---------- DMA (2) ----------

uint32_t h_NdisMRegisterScatterGatherDma(uint64_t MiniportAdapterHandle, uint64_t DmaDesc, uint64_t OutDmaHandlePtr) {
    if (!DmaDesc || !OutDmaHandlePtr) return kNdisStatusInvalidParam;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        H = AllocHandleLocked(5u, 0, MiniportAdapterHandle);
    }
    return WriteU64(OutDmaHandlePtr, H) ? kNdisStatusSuccess : kNdisStatusInvalidParam;
}

void h_NdisMDeregisterScatterGatherDma(uint64_t NdisMiniportDmaHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.erase(NdisMiniportDmaHandle);
}

// ---------- Memory (2) ----------

uint64_t h_NdisAllocateMemoryWithTagPriority(uint64_t NdisHandle, uint32_t Length, uint32_t Tag, uint32_t Priority) {
    (void)NdisHandle; (void)Priority;
    auto* U = CurUc();
    if (!U || Length == 0 || Length > (64u * 1024u * 1024u)) return 0;
    uint64_t Ptr = UnicornMem::AllocatePoolWithTag(U, Length, Tag ? Tag : 0x5349444Eu);
    if (!Ptr) return 0;
    if (auto* Host = (uint8_t*)UnicornMem::UcToHost(Ptr)) {
        memset(Host, 0, Length);
    }
    std::lock_guard<std::mutex> G(gNdisMu);
    gOwnedAllocs[Ptr] = { Length, Tag };
    return Ptr;
}

void h_NdisFreeMemory(uint64_t VirtualAddress, uint32_t Length, uint32_t MemoryFlags) {
    (void)Length; (void)MemoryFlags;
    if (!VirtualAddress) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        Owned = (gOwnedAllocs.erase(VirtualAddress) != 0);
    }
    if (Owned) {
        SafeFreeGuest(VirtualAddress);
    }
}

// ---------- SpinLock / Event / RWLock (10) ----------

void h_NdisAllocateSpinLock(uint64_t SpinLockPtr) {
    if (SpinLockPtr) WriteU64(SpinLockPtr, 0);
}

void h_NdisFreeSpinLock(uint64_t SpinLockPtr) {
    if (SpinLockPtr) WriteU64(SpinLockPtr, 0);
}

void h_NdisAcquireSpinLock(uint64_t SpinLockPtr) {
    if (SpinLockPtr) WriteU64(SpinLockPtr, 1);
}

void h_NdisReleaseSpinLock(uint64_t SpinLockPtr) {
    if (SpinLockPtr) WriteU64(SpinLockPtr, 0);
}

void h_NdisInitializeEvent(uint64_t EventPtr) {
    if (!EventPtr) return;
    std::lock_guard<std::mutex> G(gNdisMu);
    gEvents[EventPtr] = { false };
}

void h_NdisSetEvent(uint64_t EventPtr) {
    if (!EventPtr) return;
    std::lock_guard<std::mutex> G(gNdisMu);
    gEvents[EventPtr].Signaled = true;
}

void h_NdisResetEvent(uint64_t EventPtr) {
    if (!EventPtr) return;
    std::lock_guard<std::mutex> G(gNdisMu);
    gEvents[EventPtr].Signaled = false;
}

uint8_t h_NdisWaitEvent(uint64_t EventPtr, uint32_t MsToWait) {
    (void)MsToWait;
    if (!EventPtr) return 0;
    std::lock_guard<std::mutex> G(gNdisMu);
    auto It = gEvents.find(EventPtr);
    return (It != gEvents.end() && It->second.Signaled) ? 1u : 0u;
}

uint64_t h_NdisAllocateRWLock(uint64_t NdisHandle) {
    (void)NdisHandle;
    auto* U = CurUc();
    if (!U) return 0;
    uint64_t LockUc = UnicornMem::AllocatePoolWithTag(U, 0x40u, 0x5752444Eu);
    if (!LockUc) return 0;
    if (auto* H = UnicornMem::UcToHost(LockUc)) memset(H, 0, 0x40u);
    std::lock_guard<std::mutex> G(gNdisMu);
    gRwLocks.insert(LockUc);
    return LockUc;
}

void h_NdisFreeRWLock(uint64_t LockHandle) {
    if (!LockHandle) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        Owned = (gRwLocks.erase(LockHandle) != 0);
    }
    if (Owned) {
        SafeFreeGuest(LockHandle);
    }
}

// ---------- NBL Pool / Alloc / Free / DataBuffer (7) ----------

uint64_t h_NdisAllocateNetBufferListPool(uint64_t NdisHandle, uint64_t ParamsPtr) {
    (void)NdisHandle;
    auto* U = CurUc();
    if (!U || !ParamsPtr) return 0;
    uint8_t Raw[16] = {};
    if (!UnicornMem::ReadGuestBytes(U, ParamsPtr, Raw, sizeof(Raw))) return 0;
    NdisPoolInfo Info;
    Info.AllocNetBuffer = (Raw[5] != 0);
    memcpy(&Info.ContextSize, Raw + 6, 2);
    memcpy(&Info.PoolTag, Raw + 8, 4);
    memcpy(&Info.DataSize, Raw + 12, 4);
    if (Info.DataSize > (16u * 1024u * 1024u)) Info.DataSize = 16u * 1024u * 1024u;
    std::lock_guard<std::mutex> G(gNdisMu);
    Info.PoolHandleUc = AllocHandleLocked(8u, 0, 0);
    gNblPools[Info.PoolHandleUc] = Info;
    return Info.PoolHandleUc;
}

void h_NdisFreeNetBufferListPool(uint64_t PoolHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gNblPools.erase(PoolHandle);
    gRegistrations.erase(PoolHandle);
}

uint64_t h_NdisAllocateNetBufferAndNetBufferList(
    uint64_t PoolHandle,
    uint16_t ContextSize,
    uint16_t ContextBackFill,
    uint64_t MdlChain,
    uint32_t DataOffset,
    uint64_t DataLength)
{
    auto* U = CurUc();
    if (!U) return 0;
    NdisPoolInfo PoolInfo{};
    bool HasPool = false;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        auto It = gNblPools.find(PoolHandle);
        if (It != gNblPools.end()) { PoolInfo = It->second; HasPool = true; }
    }
    uint32_t Tag = (HasPool && PoolInfo.PoolTag) ? PoolInfo.PoolTag : 0x4C424E4Eu;
    uint64_t NblUc = UnicornMem::AllocatePoolWithTag(U, kNblSize, Tag);
    uint64_t NbUc = UnicornMem::AllocatePoolWithTag(U, kNbSize, Tag);
    if (!NblUc || !NbUc) {
        SafeFreeGuest(NblUc);
        SafeFreeGuest(NbUc);
        return 0;
    }
    if (auto* P = UnicornMem::UcToHost(NblUc)) memset(P, 0, kNblSize);
    if (auto* P = UnicornMem::UcToHost(NbUc)) memset(P, 0, kNbSize);

    uint64_t EffDataLen = DataLength;
    uint64_t CtxUc = 0;
    uint16_t EffCtxSz = ContextSize ? ContextSize : (HasPool ? PoolInfo.ContextSize : 0);
    if (EffCtxSz > 0) {
        size_t Tot = kNblCtxHeaderSize + (size_t)EffCtxSz + (size_t)ContextBackFill;
        CtxUc = UnicornMem::AllocatePoolWithTag(U, Tot, Tag);
        if (CtxUc) {
            if (auto* CP = (uint8_t*)UnicornMem::UcToHost(CtxUc)) {
                memset(CP, 0, Tot);
                memcpy(CP + 0x08, &EffCtxSz, 2);
                memcpy(CP + 0x0A, &ContextBackFill, 2);
            }
            UnicornMem::WriteGuestBytes(U, NblUc + kNblOffContext, &CtxUc, 8);
        }
    }

    UnicornMem::WriteGuestBytes(U, NblUc + kNblOffFirstNb, &NbUc, 8);
    UnicornMem::WriteGuestBytes(U, NblUc + kNblOffPoolHandle, &PoolHandle, 8);
    UnicornMem::WriteGuestBytes(U, NbUc + kNbOffCurrentMdl, &MdlChain, 8);
    UnicornMem::WriteGuestBytes(U, NbUc + kNbOffCurrentMdlOffset, &DataOffset, 4);
    uint32_t Len32 = (uint32_t)(std::min)(EffDataLen, (uint64_t)0xFFFFFFFFu);
    UnicornMem::WriteGuestBytes(U, NbUc + kNbOffDataLength, &Len32, 4);
    UnicornMem::WriteGuestBytes(U, NbUc + kNbOffMdlChain, &MdlChain, 8);
    UnicornMem::WriteGuestBytes(U, NbUc + kNbOffDataOffset, &DataOffset, 4);

    NdisNblTrack Trk;
    Trk.NblUc = NblUc;
    Trk.NbUc = NbUc;
    if (CtxUc) Trk.ExtraContextsUc.push_back(CtxUc);
    std::lock_guard<std::mutex> G(gNdisMu);
    gOwnedNbls[NblUc] = std::move(Trk);
    return NblUc;
}

uint64_t h_NdisAllocateNetBufferList(uint64_t PoolHandle, uint16_t ContextSize, uint16_t ContextBackFill) {
    return h_NdisAllocateNetBufferAndNetBufferList(PoolHandle, ContextSize, ContextBackFill, 0, 0, 0);
}

void h_NdisFreeNetBufferList(uint64_t NetBufferList) {
    if (!NetBufferList) return;
    NdisNblTrack Trk;
    bool Found = false;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        auto It = gOwnedNbls.find(NetBufferList);
        if (It != gOwnedNbls.end()) {
            Trk = std::move(It->second);
            gOwnedNbls.erase(It);
            Found = true;
        }
    }
    if (!Found) return;
    for (uint64_t Ctx : Trk.ExtraContextsUc) SafeFreeGuest(Ctx);
    SafeFreeGuest(Trk.DataUc);
    if (Trk.MdlUc) h_IoFreeMdl((_MDL*)Trk.MdlUc);
    SafeFreeGuest(Trk.NbUc);
    SafeFreeGuest(Trk.NblUc);
}

uint32_t h_NdisAllocateNetBufferListContext(uint64_t NetBufferList, uint16_t ContextSize, uint16_t ContextBackFill, uint32_t PoolTag) {
    auto* U = CurUc();
    if (!U || !NetBufferList || ContextSize == 0) return kNdisStatusInvalidParam;
    size_t Tot = kNblCtxHeaderSize + (size_t)ContextSize + (size_t)ContextBackFill;
    uint64_t CtxUc = UnicornMem::AllocatePoolWithTag(U, Tot, PoolTag ? PoolTag : 0x58434E4Eu);
    if (!CtxUc) return kNdisStatusResources;
    uint64_t OldCtx = 0;
    UnicornMem::ReadGuestBytes(U, NetBufferList + kNblOffContext, &OldCtx, 8);
    if (auto* CP = (uint8_t*)UnicornMem::UcToHost(CtxUc)) {
        memset(CP, 0, Tot);
        memcpy(CP + 0x00, &OldCtx, 8);
        memcpy(CP + 0x08, &ContextSize, 2);
        memcpy(CP + 0x0A, &ContextBackFill, 2);
    }
    UnicornMem::WriteGuestBytes(U, NetBufferList + kNblOffContext, &CtxUc, 8);
    std::lock_guard<std::mutex> G(gNdisMu);
    auto It = gOwnedNbls.find(NetBufferList);
    if (It != gOwnedNbls.end()) It->second.ExtraContextsUc.push_back(CtxUc);
    return kNdisStatusSuccess;
}

uint64_t h_NdisGetDataBuffer(uint64_t NetBuffer, uint32_t BytesNeeded, uint64_t Storage, uint32_t AlignMultiple, uint32_t AlignOffset) {
    auto* U = CurUc();
    if (!U || !NetBuffer || BytesNeeded == 0) return 0;
    uint64_t MdlUc = 0;
    uint32_t MdlOff = 0, DataLen = 0;
    if (!UnicornMem::ReadGuestBytes(U, NetBuffer + kNbOffCurrentMdl, &MdlUc, 8)) return 0;
    UnicornMem::ReadGuestBytes(U, NetBuffer + kNbOffCurrentMdlOffset, &MdlOff, 4);
    UnicornMem::ReadGuestBytes(U, NetBuffer + kNbOffDataLength, &DataLen, 4);
    if (!MdlUc || DataLen < BytesNeeded) return 0;

    auto ReadMdlInfo = [&](uint64_t MUc, uint32_t& OutByteCount, uint64_t& OutNext) -> uint64_t {
        OutByteCount = 0;
        OutNext = 0;
        _MDL MdlCopy{};
        if (!UnicornMem::ReadGuestBytes(U, MUc, &MdlCopy, sizeof(MdlCopy))) return 0;
        OutByteCount = MdlCopy.ByteCount;
        OutNext = (uint64_t)MdlCopy.Next;
        if (MdlCopy.MappedSystemVa) return (uint64_t)MdlCopy.MappedSystemVa;
        if (MdlCopy.StartVa) return (uint64_t)MdlCopy.StartVa + (uint64_t)MdlCopy.ByteOffset;
        return 0;
    };

    // Fast path: contiguous inside first MDL and satisfies alignment constraint
    uint32_t FirstCount = 0;
    uint64_t FirstNext = 0;
    uint64_t FirstVa = ReadMdlInfo(MdlUc, FirstCount, FirstNext);
    if (!FirstVa) return 0;
    if (MdlOff <= FirstCount && (FirstCount - MdlOff) >= BytesNeeded) {
        uint64_t CandidateVa = FirstVa + MdlOff;
        if (AlignMultiple == 0 || (CandidateVa % AlignMultiple) == AlignOffset) {
            return CandidateVa;
        }
    }

    // Slow path: gather across MDL chain into Storage
    if (!Storage) return 0;
    std::vector<uint8_t> Tmp(BytesNeeded, 0);
    uint32_t Copied = 0;
    uint64_t CurMdl = MdlUc;
    uint32_t CurOff = MdlOff;
    for (int I = 0; CurMdl && Copied < BytesNeeded && I < 64; ++I) {
        uint32_t Bc = 0;
        uint64_t NextMdl = 0;
        uint64_t Va = ReadMdlInfo(CurMdl, Bc, NextMdl);
        if (!Va) return 0;
        if (CurOff < Bc) {
            uint32_t Avail = Bc - CurOff;
            uint32_t Take = (std::min)(Avail, BytesNeeded - Copied);
            if (!UnicornMem::ReadGuestBytes(U, Va + CurOff, Tmp.data() + Copied, Take)) return 0;
            Copied += Take;
        }
        CurOff = 0;
        CurMdl = NextMdl;
    }
    if (Copied < BytesNeeded) return 0;
    if (!UnicornMem::WriteGuestBytes(U, Storage, Tmp.data(), BytesNeeded)) return 0;
    return Storage;
}

// ---------- Device / WorkItem (4) ----------

uint32_t h_NdisRegisterDeviceEx(uint64_t NdisHandle, uint64_t DevObjAttrsPtr, uint64_t OutDevObjPtr, uint64_t OutNdisDevHandlePtr) {
    auto* U = CurUc();
    if (!U || !DevObjAttrsPtr || !OutDevObjPtr || !OutNdisDevHandlePtr) return kNdisStatusInvalidParam;
    uint64_t DrvUc = DRIVER_OBJ_BASE_UC;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        auto It = gRegistrations.find(NdisHandle);
        if (It != gRegistrations.end() && It->second.DriverObjUc) DrvUc = It->second.DriverObjUc;
    }
    uint64_t DevNameUs = 0, SymNameUs = 0, MajorFnsPtr = 0;
    uint32_t ExtSz = 0;
    UnicornMem::ReadGuestBytes(U, DevObjAttrsPtr + 0x08, &DevNameUs, 8);
    UnicornMem::ReadGuestBytes(U, DevObjAttrsPtr + 0x10, &SymNameUs, 8);
    UnicornMem::ReadGuestBytes(U, DevObjAttrsPtr + 0x18, &MajorFnsPtr, 8);
    UnicornMem::ReadGuestBytes(U, DevObjAttrsPtr + 0x20, &ExtSz, 4);

    _DEVICE_OBJECT* DevUc = nullptr;
    NTSTATUS St = h_IoCreateDevice((_DRIVER_OBJECT*)DrvUc, ExtSz, (PUNICODE_STRING)DevNameUs, 0x00000017u, 0x100u, FALSE, &DevUc);
    if (St != 0 || !DevUc) return (uint32_t)(St ? St : (NTSTATUS)kNdisStatusFailure);
    (void)SymNameUs;
    if (MajorFnsPtr && DrvUc) {
        if (auto* DrvHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DrvUc)) {
            uint64_t Fns[28] = {};
            if (UnicornMem::ReadGuestBytes(U, MajorFnsPtr, Fns, sizeof(Fns))) {
                for (int I = 0; I < 28; ++I) {
                    if (Fns[I]) DrvHost->MajorFunction[I] = (decltype(DrvHost->MajorFunction[I]))Fns[I];
                }
            }
        }
    }
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        H = AllocHandleLocked(6u, DrvUc, (uint64_t)DevUc);
        gDeviceHandles[H] = (uint64_t)DevUc;
    }
    WriteU64(OutDevObjPtr, (uint64_t)DevUc);
    WriteU64(OutNdisDevHandlePtr, H);
    Logger::Log("{GRN}\tNdisRegisterDeviceEx: dev=0x%llx -> handle=0x%llx{RESET}\n", (uint64_t)DevUc, H);
    return kNdisStatusSuccess;
}

void h_NdisDeregisterDeviceEx(uint64_t NdisDeviceHandle) {
    uint64_t DevUc = 0;
    {
        std::lock_guard<std::mutex> G(gNdisMu);
        auto It = gDeviceHandles.find(NdisDeviceHandle);
        if (It != gDeviceHandles.end()) {
            DevUc = It->second;
            gDeviceHandles.erase(It);
        }
        gRegistrations.erase(NdisDeviceHandle);
    }
    (void)DevUc;
}

uint64_t h_NdisAllocateIoWorkItem(uint64_t NdisObjectHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    return AllocHandleLocked(7u, 0, NdisObjectHandle);
}

void h_NdisFreeIoWorkItem(uint64_t NdisIoWorkItemHandle) {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.erase(NdisIoWorkItemHandle);
}

} // namespace

void RegisterExports() {
    AddNdisExport("NdisRegisterProtocolDriver", h_NdisRegisterProtocolDriver);
    AddNdisExport("NdisDeregisterProtocolDriver", h_NdisDeregisterProtocolDriver);
    AddNdisExport("NdisFRegisterFilterDriver", h_NdisFRegisterFilterDriver);
    AddNdisExport("NdisFDeregisterFilterDriver", h_NdisFDeregisterFilterDriver);
    AddNdisExport("NdisMRegisterMiniportDriver", h_NdisMRegisterMiniportDriver);
    AddNdisExport("NdisMDeregisterMiniportDriver", h_NdisMDeregisterMiniportDriver);
    AddNdisExport("NdisOpenAdapterEx", h_NdisOpenAdapterEx);
    AddNdisExport("NdisCloseAdapterEx", h_NdisCloseAdapterEx);
    AddNdisExport("NdisMSetMiniportAttributes", h_NdisMSetMiniportAttributes);
    AddNdisExport("NdisMIndicateStatusEx", h_NdisMIndicateStatusEx);
    AddNdisExport("NdisGetVersion", h_NdisGetVersion);
    AddNdisExport("NdisOidRequest", h_NdisOidRequest);
    AddNdisExport("NdisSendNetBufferLists", h_NdisSendNetBufferLists);
    AddNdisExport("NdisFSendNetBufferLists", h_NdisFSendNetBufferLists);
    AddNdisExport("NdisFSendNetBufferListsComplete", h_NdisFSendNetBufferListsComplete);
    AddNdisExport("NdisMSendNetBufferListsComplete", h_NdisMSendNetBufferListsComplete);
    AddNdisExport("NdisFReturnNetBufferLists", h_NdisFReturnNetBufferLists);
    AddNdisExport("NdisMRegisterScatterGatherDma", h_NdisMRegisterScatterGatherDma);
    AddNdisExport("NdisMDeregisterScatterGatherDma", h_NdisMDeregisterScatterGatherDma);
    AddNdisExport("NdisAllocateMemoryWithTagPriority", h_NdisAllocateMemoryWithTagPriority);
    AddNdisExport("NdisFreeMemory", h_NdisFreeMemory);
    AddNdisExport("NdisAllocateSpinLock", h_NdisAllocateSpinLock);
    AddNdisExport("NdisFreeSpinLock", h_NdisFreeSpinLock);
    AddNdisExport("NdisAcquireSpinLock", h_NdisAcquireSpinLock);
    AddNdisExport("NdisReleaseSpinLock", h_NdisReleaseSpinLock);
    AddNdisExport("NdisInitializeEvent", h_NdisInitializeEvent);
    AddNdisExport("NdisSetEvent", h_NdisSetEvent);
    AddNdisExport("NdisResetEvent", h_NdisResetEvent);
    AddNdisExport("NdisWaitEvent", h_NdisWaitEvent);
    AddNdisExport("NdisAllocateRWLock", h_NdisAllocateRWLock);
    AddNdisExport("NdisFreeRWLock", h_NdisFreeRWLock);
    AddNdisExport("NdisAllocateNetBufferListPool", h_NdisAllocateNetBufferListPool);
    AddNdisExport("NdisFreeNetBufferListPool", h_NdisFreeNetBufferListPool);
    AddNdisExport("NdisAllocateNetBufferAndNetBufferList", h_NdisAllocateNetBufferAndNetBufferList);
    AddNdisExport("NdisFreeNetBufferList", h_NdisFreeNetBufferList);
    AddNdisExport("NdisAllocateNetBufferList", h_NdisAllocateNetBufferList);
    AddNdisExport("NdisAllocateNetBufferListContext", h_NdisAllocateNetBufferListContext);
    AddNdisExport("NdisGetDataBuffer", h_NdisGetDataBuffer);
    AddNdisExport("NdisRegisterDeviceEx", h_NdisRegisterDeviceEx);
    AddNdisExport("NdisDeregisterDeviceEx", h_NdisDeregisterDeviceEx);
    AddNdisExport("NdisAllocateIoWorkItem", h_NdisAllocateIoWorkItem);
    AddNdisExport("NdisFreeIoWorkItem", h_NdisFreeIoWorkItem);
}

void TrackNdisAlloc(uint64_t Addr, uint64_t Size, uint32_t Tag) {
    if (!Addr) return;
    std::lock_guard<std::mutex> G(gNdisMu);
    gOwnedAllocs[Addr] = { Size, Tag };
}

bool UntrackNdisAlloc(uint64_t Addr) {
    if (!Addr) return false;
    std::lock_guard<std::mutex> G(gNdisMu);
    return gOwnedAllocs.erase(Addr) != 0;
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gNdisMu);
    gRegistrations.clear();
    gNblPools.clear();
    gOwnedNbls.clear();
    gOwnedAllocs.clear();
    gEvents.clear();
    gRwLocks.clear();
    gDeviceHandles.clear();
    gNextHandle = 0x4E44490000000001ULL;
}

} // namespace NetNdis
