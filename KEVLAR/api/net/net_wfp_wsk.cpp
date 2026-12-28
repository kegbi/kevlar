#include "api/net/net_wfp_wsk.h"
#include "api/mm/mm_mdl.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "host/providers/provider.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <ostream>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace NetWfpWsk {
namespace {

constexpr NTSTATUS kStatusSuccess = 0x00000000L;
constexpr NTSTATUS kStatusNotSupported = (NTSTATUS)0xC00000BBL;
constexpr NTSTATUS kStatusInvalidParam = (NTSTATUS)0xC000000DL;
constexpr NTSTATUS kStatusInsufficientResources = (NTSTATUS)0xC000009AL;
constexpr NTSTATUS kStatusFwpCalloutNotFound = (NTSTATUS)0xC0220001L;
constexpr NTSTATUS kStatusFwpNullPointer = (NTSTATUS)0xC022001CL;

constexpr uint32_t kFwpActionPermit = 0x00001002u;
constexpr uint32_t kFwpsRightActionWrite = 0x00000001u;
constexpr uint32_t kFwpsPacketNotInjectedBySelf = 0u;
constexpr uint32_t kFwpsPacketInjectedBySelf = 1u;

#pragma pack(push, 8)
struct FwpsCallout0 {
    GUID     CalloutKey;
    uint32_t Flags;
    uint32_t Pad;
    uint64_t ClassifyFn;
    uint64_t NotifyFn;
    uint64_t FlowDeleteFn;
};
struct FwpsIncomingValues0 {
    uint16_t LayerId;
    uint16_t Pad0;
    uint32_t ValueCount;
    uint64_t IncomingValuePtr;
};
struct FwpsClassifyOut0 {
    uint32_t ActionType;
    uint32_t Pad0;
    uint64_t OutContext;
    uint64_t FilterId;
    uint32_t Rights;
    uint32_t Flags;
};
struct WskProviderNpi {
    uint64_t Client;
    uint64_t Dispatch;
};
struct WskProviderDispatch {
    uint16_t Version;
    uint16_t Reserved;
    uint32_t Pad;
    uint64_t WskSocket;
    uint64_t WskSocketConnect;
    uint64_t WskControlClient;
    uint64_t WskGetAddressInfo;
    uint64_t WskFreeAddressInfo;
};
#pragma pack(pop)

static_assert(sizeof(FwpsCallout0) == 0x30, "FWPS_CALLOUT0 x64 size mismatch");
static_assert(sizeof(FwpsIncomingValues0) == 0x10, "FWPS_INCOMING_VALUES0 x64 size mismatch");
static_assert(sizeof(FwpsClassifyOut0) == 0x20, "FWPS_CLASSIFY_OUT0 x64 size mismatch");
static_assert(sizeof(WskProviderNpi) == 0x10, "WSK_PROVIDER_NPI x64 size mismatch");
static_assert(sizeof(WskProviderDispatch) == 0x30, "WSK_PROVIDER_DISPATCH x64 size mismatch");

constexpr size_t kFwpsIncomingMetaSize = 0x120u; // >= 0x100
constexpr size_t kFwpsFilterSize = 0x90u;        // >= 0x80
constexpr size_t kNblSize = 0xB0u;
constexpr size_t kNbSize = 0xB8u;

struct CalloutEntry {
    uint32_t Id = 0;
    uint32_t Version = 0; // 0..3
    GUID Key{};
    uint32_t Flags = 0;
    uint64_t ClassifyFn = 0;
    uint64_t NotifyFn = 0;
    uint64_t FlowDeleteFn = 0;
};

struct FlowCtxKey {
    uint64_t FlowId = 0;
    uint16_t LayerId = 0;
    uint32_t CalloutId = 0;
    bool operator==(const FlowCtxKey& O) const {
        return FlowId == O.FlowId && LayerId == O.LayerId && CalloutId == O.CalloutId;
    }
};
struct FlowCtxKeyHash {
    size_t operator()(const FlowCtxKey& K) const {
        size_t H = std::hash<uint64_t>{}(K.FlowId);
        H ^= std::hash<uint16_t>{}(K.LayerId) + 0x9e3779b9u + (H << 6) + (H >> 2);
        H ^= std::hash<uint32_t>{}(K.CalloutId) + 0x9e3779b9u + (H << 6) + (H >> 2);
        return H;
    }
};

struct WfpNblTrack {
    uint64_t NblUc = 0;
    uint64_t NbUc = 0;
    uint64_t MdlUc = 0;
    uint64_t DataUc = 0;
    bool IsClone = false;
};

std::mutex gWfpMu;
uint32_t gNextCalloutId = 1u;
uint64_t gNextWfpHandle = 0x5746500000000001ULL;
std::unordered_map<uint32_t, CalloutEntry> gCallouts;
std::unordered_set<uint64_t> gInjectionHandles;
std::unordered_set<uint64_t> gRedirectHandles;
std::unordered_set<uint64_t> gClassifyHandles;
std::unordered_set<uint64_t> gEngineHandles;
std::unordered_set<uint64_t> gInjectedNbls;
std::unordered_map<FlowCtxKey, uint64_t, FlowCtxKeyHash> gFlowContexts;
std::unordered_map<uint64_t, WfpNblTrack> gWfpNbls;
uint8_t gFwppDpTable[0x28] = {};
uint8_t gFwppEdpTable[0x20] = {};
uint8_t gFwpsL2Table[0x60] = {};

std::mutex gWskMu;
uint64_t gNextWskClient = 0x57534B0000000001ULL;
std::unordered_map<uint64_t, uint64_t> gWskRegistrations; // regPtr -> clientObj
uint64_t gWskDispatchUc = 0;
uint64_t gWskSentinels[5] = {};

uc_engine* CurUc() {
    auto* U = UnicornThread::GetCurrentEngine();
    return U ? U : UnicornEmu::PrimaryEngine;
}

bool WriteU32(uint64_t Ptr, uint32_t Val) {
    auto* U = CurUc();
    return (U && Ptr) ? UnicornMem::WriteGuestBytes(U, Ptr, &Val, 4) : false;
}

bool WriteU64(uint64_t Ptr, uint64_t Val) {
    auto* U = CurUc();
    return (U && Ptr) ? UnicornMem::WriteGuestBytes(U, Ptr, &Val, 8) : false;
}

void SafeFreeGuest(uint64_t Addr) {
    if (!Addr) return;
    auto* U = CurUc();
    if (U && UnicornMem::IsTracked(Addr)) UnicornMem::FreePool(U, Addr);
}

void AddWfpExport(const char* Name, PVOID Fn) {
    Provider::AddFuncImpl(Name, Fn);
    Provider::AddFuncImpl((std::string("fwpkclnt.sys!") + Name).c_str(), Fn);
    Provider::AddFuncImpl((std::string("netio.sys!") + Name).c_str(), Fn);
}

void AddWskExport(const char* Name, PVOID Fn) {
    Provider::AddFuncImpl(Name, Fn);
    Provider::AddFuncImpl((std::string("netio.sys!") + Name).c_str(), Fn);
}

// ---------- WSK Provider Dispatch Stubs ----------

NTSTATUS h_WskSocket(uint64_t Client, uint32_t Af, uint16_t SockType, uint32_t Proto, uint32_t Flags, uint64_t SockCtx, uint64_t Dispatch, uint64_t OwningProc, uint64_t OwningThread, uint64_t SecDesc, uint64_t Irp) {
    (void)Client; (void)Af; (void)SockType; (void)Proto; (void)Flags; (void)SockCtx; (void)Dispatch; (void)OwningProc; (void)OwningThread; (void)SecDesc; (void)Irp;
    return kStatusNotSupported;
}

NTSTATUS h_WskSocketConnect(uint64_t Client, uint16_t SockType, uint32_t Proto, uint64_t LocalAddr, uint64_t RemoteAddr, uint32_t Flags, uint64_t SockCtx, uint64_t Dispatch, uint64_t OwningProc, uint64_t OwningThread, uint64_t SecDesc, uint64_t Irp) {
    (void)Client; (void)SockType; (void)Proto; (void)LocalAddr; (void)RemoteAddr; (void)Flags; (void)SockCtx; (void)Dispatch; (void)OwningProc; (void)OwningThread; (void)SecDesc; (void)Irp;
    return kStatusNotSupported;
}

NTSTATUS h_WskControlClient(uint64_t Client, uint32_t ControlCode, uint64_t InputSize, uint64_t InputBuf, uint64_t OutputSize, uint64_t OutputBuf, uint64_t OutSizeRet, uint64_t Irp) {
    (void)Client; (void)ControlCode; (void)InputSize; (void)InputBuf; (void)OutputSize; (void)OutputBuf; (void)Irp;
    if (OutSizeRet) WriteU64(OutSizeRet, 0);
    return kStatusNotSupported;
}

NTSTATUS h_WskGetAddressInfo(uint64_t Client, uint64_t NodeName, uint64_t ServiceName, uint32_t NameSpace, uint64_t Provider, uint64_t Hints, uint64_t Result, uint64_t OwningProc, uint64_t OwningThread, uint64_t Irp) {
    (void)Client; (void)NodeName; (void)ServiceName; (void)NameSpace; (void)Provider; (void)Hints; (void)OwningProc; (void)OwningThread; (void)Irp;
    if (Result) WriteU64(Result, 0);
    return kStatusNotSupported;
}

void h_WskFreeAddressInfo(uint64_t Client, uint64_t AddrInfo) {
    (void)Client; (void)AddrInfo;
}

// ---------- WFP Callouts (6) ----------

NTSTATUS RegisterCalloutImpl(uint32_t Version, uint64_t DeviceObject, uint64_t CalloutPtr, uint64_t OutCalloutIdPtr) {
    (void)DeviceObject;
    auto* U = CurUc();
    if (!U || !CalloutPtr) return kStatusFwpNullPointer;
    FwpsCallout0 Raw{};
    if (!UnicornMem::ReadGuestBytes(U, CalloutPtr, &Raw, sizeof(Raw))) return kStatusInvalidParam;
    uint32_t Id = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        Id = gNextCalloutId++;
        gCallouts[Id] = { Id, Version, Raw.CalloutKey, Raw.Flags, Raw.ClassifyFn, Raw.NotifyFn, Raw.FlowDeleteFn };
    }
    if (OutCalloutIdPtr) WriteU32(OutCalloutIdPtr, Id);
    Logger::Log("{GRN}\tFwpsCalloutRegister%u: id=%u classify=0x%llx notify=0x%llx{RESET}\n",
        Version, Id, Raw.ClassifyFn, Raw.NotifyFn);
    return kStatusSuccess;
}

NTSTATUS h_FwpsCalloutRegister0(uint64_t Dev, uint64_t Callout, uint64_t OutId) { return RegisterCalloutImpl(0, Dev, Callout, OutId); }
NTSTATUS h_FwpsCalloutRegister1(uint64_t Dev, uint64_t Callout, uint64_t OutId) { return RegisterCalloutImpl(1, Dev, Callout, OutId); }
NTSTATUS h_FwpsCalloutRegister2(uint64_t Dev, uint64_t Callout, uint64_t OutId) { return RegisterCalloutImpl(2, Dev, Callout, OutId); }
NTSTATUS h_FwpsCalloutRegister3(uint64_t Dev, uint64_t Callout, uint64_t OutId) { return RegisterCalloutImpl(3, Dev, Callout, OutId); }

NTSTATUS h_FwpsCalloutUnregisterById0(uint32_t CalloutId) {
    std::lock_guard<std::mutex> G(gWfpMu);
    return gCallouts.erase(CalloutId) ? kStatusSuccess : kStatusFwpCalloutNotFound;
}

NTSTATUS h_FwpsCalloutUnregisterByKey0(uint64_t KeyPtr) {
    auto* U = CurUc();
    if (!U || !KeyPtr) return kStatusFwpNullPointer;
    GUID Key{};
    if (!UnicornMem::ReadGuestBytes(U, KeyPtr, &Key, sizeof(Key))) return kStatusInvalidParam;
    std::lock_guard<std::mutex> G(gWfpMu);
    for (auto It = gCallouts.begin(); It != gCallouts.end(); ++It) {
        if (memcmp(&It->second.Key, &Key, sizeof(GUID)) == 0) {
            gCallouts.erase(It);
            return kStatusSuccess;
        }
    }
    return kStatusFwpCalloutNotFound;
}

// ---------- WFP Injection (8) ----------

NTSTATUS h_FwpsInjectionHandleCreate0(uint16_t AddressFamily, uint32_t Flags, uint64_t OutHandlePtr) {
    (void)AddressFamily; (void)Flags;
    if (!OutHandlePtr) return kStatusFwpNullPointer;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        H = gNextWfpHandle; gNextWfpHandle += 8ULL;
        gInjectionHandles.insert(H);
    }
    return WriteU64(OutHandlePtr, H) ? kStatusSuccess : kStatusInvalidParam;
}

NTSTATUS h_FwpsInjectionHandleDestroy0(uint64_t Handle) {
    std::lock_guard<std::mutex> G(gWfpMu);
    return gInjectionHandles.erase(Handle) ? kStatusSuccess : kStatusInvalidParam;
}

uint32_t h_FwpsQueryPacketInjectionState0(uint64_t InjectionHandle, uint64_t Nbl, uint64_t InjectionContextPtr) {
    (void)InjectionHandle;
    if (InjectionContextPtr) WriteU64(InjectionContextPtr, 0);
    std::lock_guard<std::mutex> G(gWfpMu);
    return gInjectedNbls.count(Nbl) ? kFwpsPacketInjectedBySelf : kFwpsPacketNotInjectedBySelf;
}

NTSTATUS InjectAsyncCommon(uint64_t Handle, uint64_t Nbl, uint64_t CompletionFn, uint64_t CompletionCtx) {
    if (!Handle || !Nbl) return kStatusInvalidParam;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        gInjectedNbls.insert(Nbl);
    }
    if (CompletionFn) {
        UnicornEmu::InvokeGuestFunction(CompletionFn, CompletionCtx, Nbl, 0, 0, 2, nullptr, 2u);
    }
    return kStatusSuccess;
}

NTSTATUS h_FwpsInjectNetworkSendAsync0(uint64_t H, uint64_t Ctx, uint32_t Flags, uint64_t CompId, uint64_t Nbl, uint64_t CompFn, uint64_t CompCtx) {
    (void)Ctx; (void)Flags; (void)CompId;
    return InjectAsyncCommon(H, Nbl, CompFn, CompCtx);
}
NTSTATUS h_FwpsInjectNetworkReceiveAsync0(uint64_t H, uint64_t Ctx, uint32_t Flags, uint64_t CompId, uint32_t IfIdx, uint32_t SubIfIdx, uint64_t Nbl, uint64_t CompFn, uint64_t CompCtx) {
    (void)Ctx; (void)Flags; (void)CompId; (void)IfIdx; (void)SubIfIdx;
    return InjectAsyncCommon(H, Nbl, CompFn, CompCtx);
}
NTSTATUS h_FwpsInjectTransportSendAsync0(uint64_t H, uint64_t Ctx, uint64_t EpHandle, uint32_t Flags, uint64_t SendArgs, uint16_t Af, uint64_t CompId, uint64_t Nbl, uint64_t CompFn, uint64_t CompCtx) {
    (void)Ctx; (void)EpHandle; (void)Flags; (void)SendArgs; (void)Af; (void)CompId;
    return InjectAsyncCommon(H, Nbl, CompFn, CompCtx);
}
NTSTATUS h_FwpsInjectTransportReceiveAsync0(uint64_t H, uint64_t Ctx, uint64_t Reserved, uint32_t Flags, uint16_t Af, uint64_t CompId, uint32_t IfIdx, uint32_t SubIfIdx, uint64_t Nbl, uint64_t CompFn, uint64_t CompCtx) {
    (void)Ctx; (void)Reserved; (void)Flags; (void)Af; (void)CompId; (void)IfIdx; (void)SubIfIdx;
    return InjectAsyncCommon(H, Nbl, CompFn, CompCtx);
}
NTSTATUS h_FwpsInjectForwardAsync0(uint64_t H, uint64_t Ctx, uint32_t Flags, uint16_t Af, uint64_t CompId, uint32_t IfIdx, uint64_t Nbl, uint64_t CompFn, uint64_t CompCtx) {
    (void)Ctx; (void)Flags; (void)Af; (void)CompId; (void)IfIdx;
    return InjectAsyncCommon(H, Nbl, CompFn, CompCtx);
}

// ---------- WFP NBL Helpers (4) ----------

NTSTATUS h_FwpsAllocateNetBufferAndNetBufferList0(uint64_t PoolHandle, uint16_t CtxSz, uint16_t CtxBackFill, uint64_t MdlChain, uint32_t DataOffset, uint64_t DataLength, uint64_t OutNblPtr) {
    (void)PoolHandle; (void)CtxSz; (void)CtxBackFill;
    auto* U = CurUc();
    if (!U || !OutNblPtr) return kStatusFwpNullPointer;
    uint64_t NblUc = UnicornMem::AllocatePoolWithTag(U, kNblSize, 0x5046574Eu);
    uint64_t NbUc = UnicornMem::AllocatePoolWithTag(U, kNbSize, 0x5046574Eu);
    if (!NblUc || !NbUc) {
        SafeFreeGuest(NblUc); SafeFreeGuest(NbUc);
        return kStatusInsufficientResources;
    }
    if (auto* P = UnicornMem::UcToHost(NblUc)) memset(P, 0, kNblSize);
    if (auto* P = UnicornMem::UcToHost(NbUc)) memset(P, 0, kNbSize);
    uint32_t Len32 = (uint32_t)DataLength;
    UnicornMem::WriteGuestBytes(U, NblUc + 0x08, &NbUc, 8);
    UnicornMem::WriteGuestBytes(U, NbUc + 0x08, &MdlChain, 8);
    UnicornMem::WriteGuestBytes(U, NbUc + 0x10, &DataOffset, 4);
    UnicornMem::WriteGuestBytes(U, NbUc + 0x18, &Len32, 4);
    UnicornMem::WriteGuestBytes(U, NbUc + 0x20, &MdlChain, 8);
    UnicornMem::WriteGuestBytes(U, NbUc + 0x28, &DataOffset, 4);
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        gWfpNbls[NblUc] = { NblUc, NbUc, 0, 0, false };
    }
    WriteU64(OutNblPtr, NblUc);
    return kStatusSuccess;
}

void h_FwpsFreeNetBufferList0(uint64_t Nbl) {
    if (!Nbl) return;
    WfpNblTrack Trk{};
    bool Found = false;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        auto It = gWfpNbls.find(Nbl);
        if (It != gWfpNbls.end()) { Trk = It->second; gWfpNbls.erase(It); Found = true; }
        gInjectedNbls.erase(Nbl);
    }
    if (!Found) return;
    SafeFreeGuest(Trk.DataUc);
    if (Trk.MdlUc) h_IoFreeMdl((_MDL*)Trk.MdlUc);
    SafeFreeGuest(Trk.NbUc);
    SafeFreeGuest(Trk.NblUc);
}

NTSTATUS h_FwpsAllocateCloneNetBufferList0(uint64_t OriginalNbl, uint64_t NblPool, uint64_t NbPool, uint32_t CloneFlags, uint64_t OutClonePtr) {
    (void)NblPool; (void)NbPool; (void)CloneFlags;
    if (!OriginalNbl || !OutClonePtr) return kStatusFwpNullPointer;
    auto* U = CurUc();
    if (!U) return kStatusInvalidParam;
    uint64_t CloneUc = UnicornMem::AllocatePoolWithTag(U, kNblSize, 0x4346574Eu);
    if (!CloneUc) return kStatusInsufficientResources;
    uint8_t Copy[kNblSize] = {};
    if (UnicornMem::ReadGuestBytes(U, OriginalNbl, Copy, kNblSize)) {
        UnicornMem::WriteGuestBytes(U, CloneUc, Copy, kNblSize);
    } else if (auto* P = UnicornMem::UcToHost(CloneUc)) {
        memset(P, 0, kNblSize);
    }
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        gWfpNbls[CloneUc] = { CloneUc, 0, 0, 0, true };
    }
    WriteU64(OutClonePtr, CloneUc);
    return kStatusSuccess;
}

void h_FwpsFreeCloneNetBufferList0(uint64_t CloneNbl, uint32_t FreeCloneFlags) {
    (void)FreeCloneFlags;
    h_FwpsFreeNetBufferList0(CloneNbl);
}

// ---------- WFP Flow / Classify / Redirect (8) ----------

NTSTATUS h_FwpsFlowAssociateContext0(uint64_t FlowId, uint16_t LayerId, uint32_t CalloutId, uint64_t FlowContext) {
    std::lock_guard<std::mutex> G(gWfpMu);
    gFlowContexts[{ FlowId, LayerId, CalloutId }] = FlowContext;
    return kStatusSuccess;
}

NTSTATUS h_FwpsFlowRemoveContext0(uint64_t FlowId, uint16_t LayerId, uint32_t CalloutId) {
    std::lock_guard<std::mutex> G(gWfpMu);
    gFlowContexts.erase({ FlowId, LayerId, CalloutId });
    return kStatusSuccess;
}

NTSTATUS h_FwpsAcquireClassifyHandle0(uint64_t ClassifyContext, uint32_t Flags, uint64_t OutHandlePtr) {
    (void)ClassifyContext; (void)Flags;
    if (!OutHandlePtr) return kStatusFwpNullPointer;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        H = gNextWfpHandle; gNextWfpHandle += 8ULL;
        gClassifyHandles.insert(H);
    }
    return WriteU64(OutHandlePtr, H) ? kStatusSuccess : kStatusInvalidParam;
}

void h_FwpsReleaseClassifyHandle0(uint64_t ClassifyHandle) {
    std::lock_guard<std::mutex> G(gWfpMu);
    gClassifyHandles.erase(ClassifyHandle);
}

NTSTATUS h_FwpsApplyModifiedLayerData0(uint64_t ClassifyHandle, uint64_t ModifiedLayerData, uint32_t Flags) {
    (void)Flags;
    if (!ClassifyHandle || !ModifiedLayerData) return kStatusInvalidParam;
    return kStatusSuccess;
}

void h_FwpsCompleteOperation0(uint64_t CompletionContext, uint64_t NetBufferList) {
    (void)CompletionContext; (void)NetBufferList;
}

NTSTATUS h_FwpsRedirectHandleCreate0(uint64_t ProviderGuid, uint32_t Flags, uint64_t OutHandlePtr) {
    (void)ProviderGuid; (void)Flags;
    if (!OutHandlePtr) return kStatusFwpNullPointer;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        H = gNextWfpHandle; gNextWfpHandle += 8ULL;
        gRedirectHandles.insert(H);
    }
    return WriteU64(OutHandlePtr, H) ? kStatusSuccess : kStatusInvalidParam;
}

void h_FwpsRedirectHandleDestroy0(uint64_t RedirectHandle) {
    std::lock_guard<std::mutex> G(gWfpMu);
    gRedirectHandles.erase(RedirectHandle);
}

// ---------- Fwpm* (4) ----------

NTSTATUS h_FwpmEngineOpen0(uint64_t ServerName, uint32_t AuthnService, uint64_t AuthIdentity, uint64_t Session, uint64_t OutEngineHandlePtr) {
    (void)ServerName; (void)AuthnService; (void)AuthIdentity; (void)Session;
    if (!OutEngineHandlePtr) return kStatusFwpNullPointer;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        H = gNextWfpHandle; gNextWfpHandle += 8ULL;
        gEngineHandles.insert(H);
    }
    return WriteU64(OutEngineHandlePtr, H) ? kStatusSuccess : kStatusInvalidParam;
}

NTSTATUS h_FwpmEngineClose0(uint64_t EngineHandle) {
    std::lock_guard<std::mutex> G(gWfpMu);
    return gEngineHandles.erase(EngineHandle) ? kStatusSuccess : kStatusInvalidParam;
}

NTSTATUS h_FwpmFilterAdd0(uint64_t EngineHandle, uint64_t Filter, uint64_t Sd, uint64_t OutFilterIdPtr) {
    (void)EngineHandle; (void)Sd;
    if (!Filter) return kStatusFwpNullPointer;
    uint64_t FilterId = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        FilterId = gNextWfpHandle++;
    }
    if (OutFilterIdPtr) WriteU64(OutFilterIdPtr, FilterId);
    return kStatusSuccess;
}

NTSTATUS h_FwpmCalloutAdd0(uint64_t EngineHandle, uint64_t Callout, uint64_t Sd, uint64_t OutCalloutIdPtr) {
    (void)EngineHandle; (void)Sd;
    if (!Callout) return kStatusFwpNullPointer;
    uint32_t Id = 0;
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        Id = gNextCalloutId++;
    }
    if (OutCalloutIdPtr) WriteU32(OutCalloutIdPtr, Id);
    return kStatusSuccess;
}

// ---------- WSK NPI (4) ----------

NTSTATUS h_WskRegister(uint64_t WskClientNpiPtr, uint64_t WskRegistrationPtr) {
    if (!WskClientNpiPtr || !WskRegistrationPtr) return kStatusInvalidParam;
    uint64_t ClientId = 0;
    {
        std::lock_guard<std::mutex> G(gWskMu);
        ClientId = gNextWskClient; gNextWskClient += 8ULL;
        gWskRegistrations[WskRegistrationPtr] = ClientId;
    }
    WriteU64(WskRegistrationPtr, 1ULL);
    WriteU64(WskRegistrationPtr + 8, ClientId);
    return kStatusSuccess;
}

void h_WskDeregister(uint64_t WskRegistrationPtr) {
    if (!WskRegistrationPtr) return;
    std::lock_guard<std::mutex> G(gWskMu);
    gWskRegistrations.erase(WskRegistrationPtr);
    WriteU64(WskRegistrationPtr, 0ULL);
    WriteU64(WskRegistrationPtr + 8, 0ULL);
}

NTSTATUS h_WskCaptureProviderNPI(uint64_t WskRegistrationPtr, uint32_t WaitTimeout, uint64_t OutProviderNpiPtr) {
    (void)WaitTimeout;
    auto* U = CurUc();
    if (!U || !WskRegistrationPtr || !OutProviderNpiPtr) return kStatusInvalidParam;

    uint64_t LocalSentinels[5] = {};
    bool NeedSentinels = false;
    {
        std::lock_guard<std::mutex> G(gWskMu);
        if (gWskRegistrations.find(WskRegistrationPtr) == gWskRegistrations.end())
            return kStatusInvalidParam;
        NeedSentinels = (gWskSentinels[0] == 0);
    }
    if (NeedSentinels) {
        LocalSentinels[0] = UnicornEmu::AllocateSentinel("netio.sys!WskSocket", (PVOID)h_WskSocket);
        LocalSentinels[1] = UnicornEmu::AllocateSentinel("netio.sys!WskSocketConnect", (PVOID)h_WskSocketConnect);
        LocalSentinels[2] = UnicornEmu::AllocateSentinel("netio.sys!WskControlClient", (PVOID)h_WskControlClient);
        LocalSentinels[3] = UnicornEmu::AllocateSentinel("netio.sys!WskGetAddressInfo", (PVOID)h_WskGetAddressInfo);
        LocalSentinels[4] = UnicornEmu::AllocateSentinel("netio.sys!WskFreeAddressInfo", (PVOID)h_WskFreeAddressInfo);
    }

    uint64_t ClientId = 0;
    uint64_t DispUc = 0;
    {
        std::lock_guard<std::mutex> G(gWskMu);
        auto It = gWskRegistrations.find(WskRegistrationPtr);
        if (It == gWskRegistrations.end()) return kStatusInvalidParam;
        ClientId = It->second;
        if (gWskSentinels[0] == 0 && NeedSentinels) {
            memcpy(gWskSentinels, LocalSentinels, sizeof(gWskSentinels));
        }
        if (!gWskDispatchUc) {
            gWskDispatchUc = UnicornMem::AllocatePoolWithTag(U, sizeof(WskProviderDispatch), 0x444B5357u);
            if (!gWskDispatchUc) return kStatusInsufficientResources;
            WskProviderDispatch Disp{};
            Disp.Version = 0x0100u;
            Disp.WskSocket = gWskSentinels[0];
            Disp.WskSocketConnect = gWskSentinels[1];
            Disp.WskControlClient = gWskSentinels[2];
            Disp.WskGetAddressInfo = gWskSentinels[3];
            Disp.WskFreeAddressInfo = gWskSentinels[4];
            UnicornMem::WriteGuestBytes(U, gWskDispatchUc, &Disp, sizeof(Disp));
        }
        DispUc = gWskDispatchUc;
    }
    WskProviderNpi Npi{};
    Npi.Client = ClientId;
    Npi.Dispatch = DispUc;
    UnicornMem::WriteGuestBytes(U, OutProviderNpiPtr, &Npi, sizeof(Npi));
    return kStatusSuccess;
}

void h_WskReleaseProviderNPI(uint64_t WskRegistrationPtr) {
    (void)WskRegistrationPtr;
}

} // namespace

ClassifyDispatchResult DispatchClassify(
    uint32_t CalloutId,
    uint16_t LayerId,
    uint64_t FlowContext,
    const std::vector<uint8_t>& PayloadBytes)
{
    ClassifyDispatchResult Res;
    CalloutEntry Entry{};
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        auto It = gCallouts.find(CalloutId);
        if (It == gCallouts.end()) {
            Res.Status = kStatusFwpCalloutNotFound;
            return Res;
        }
        Entry = It->second;
    }
    if (!Entry.ClassifyFn) {
        Res.Status = kStatusFwpNullPointer;
        return Res;
    }
    auto* U = CurUc();
    if (!U) {
        Res.Status = kStatusInvalidParam;
        return Res;
    }

    uint64_t InValsUc = UnicornMem::AllocatePoolWithTag(U, sizeof(FwpsIncomingValues0), 0x5646574Eu);
    uint64_t InMetaUc = UnicornMem::AllocatePoolWithTag(U, kFwpsIncomingMetaSize, 0x4D46574Eu);
    uint64_t FilterUc = UnicornMem::AllocatePoolWithTag(U, kFwpsFilterSize, 0x4646574Eu);
    uint64_t ClassOutUc = UnicornMem::AllocatePoolWithTag(U, sizeof(FwpsClassifyOut0), 0x4F46574Eu);
    uint64_t LayerDataUc = 0;
    uint64_t PayloadUc = 0;
    uint64_t MdlUc = 0;
    uint64_t NbUc = 0;

    if (!InValsUc || !InMetaUc || !FilterUc || !ClassOutUc) {
        SafeFreeGuest(InValsUc); SafeFreeGuest(InMetaUc); SafeFreeGuest(FilterUc); SafeFreeGuest(ClassOutUc);
        Res.Status = kStatusInsufficientResources;
        return Res;
    }

    if (auto* P = UnicornMem::UcToHost(InMetaUc)) memset(P, 0, kFwpsIncomingMetaSize);
    if (auto* P = UnicornMem::UcToHost(FilterUc)) memset(P, 0, kFwpsFilterSize);

    FwpsIncomingValues0 InVals{};
    InVals.LayerId = LayerId;
    UnicornMem::WriteGuestBytes(U, InValsUc, &InVals, sizeof(InVals));

    uint64_t FilterId = 0x1000ULL + CalloutId;
    UnicornMem::WriteGuestBytes(U, FilterUc + 0x00, &FilterId, 8);

    FwpsClassifyOut0 ClassOut{};
    ClassOut.ActionType = kFwpActionPermit;
    ClassOut.Rights = kFwpsRightActionWrite;
    ClassOut.FilterId = FilterId;
    UnicornMem::WriteGuestBytes(U, ClassOutUc, &ClassOut, sizeof(ClassOut));

    if (!PayloadBytes.empty()) {
        PayloadUc = UnicornMem::AllocatePoolWithTag(U, PayloadBytes.size(), 0x4446574Eu);
        LayerDataUc = UnicornMem::AllocatePoolWithTag(U, kNblSize, 0x4E46574Eu);
        NbUc = UnicornMem::AllocatePoolWithTag(U, kNbSize, 0x4246574Eu);
        if (PayloadUc && LayerDataUc && NbUc) {
            UnicornMem::WriteGuestBytes(U, PayloadUc, PayloadBytes.data(), PayloadBytes.size());
            MdlUc = (uint64_t)h_IoAllocateMdl((PVOID)PayloadUc, (ULONG)PayloadBytes.size(), FALSE, FALSE, nullptr);
            if (MdlUc) h_MmBuildMdlForNonPagedPool((_MDL*)MdlUc);
            if (auto* P = UnicornMem::UcToHost(LayerDataUc)) memset(P, 0, kNblSize);
            if (auto* P = UnicornMem::UcToHost(NbUc)) memset(P, 0, kNbSize);
            uint32_t Len32 = (uint32_t)PayloadBytes.size();
            UnicornMem::WriteGuestBytes(U, LayerDataUc + 0x08, &NbUc, 8);
            UnicornMem::WriteGuestBytes(U, NbUc + 0x08, &MdlUc, 8);
            UnicornMem::WriteGuestBytes(U, NbUc + 0x18, &Len32, 4);
            UnicornMem::WriteGuestBytes(U, NbUc + 0x20, &MdlUc, 8);
        }
    }

    // Invoke without holding gWfpMu!
    // v0: 6 args (inFixedValues, inMetaValues, layerData, filter, flowContext, classifyOut)
    // v1/v2/v3: 7 args (inFixedValues, inMetaValues, layerData, classifyContext, filter, flowContext, classifyOut)
    bool Ok = false;
    if (Entry.Version == 0) {
        Ok = UnicornEmu::InvokeGuestFunction(
            Entry.ClassifyFn, InValsUc, InMetaUc, LayerDataUc, FilterUc,
            6, nullptr, 2u /*DISPATCH_LEVEL*/, 0xFFFFFFFFu, 0x40000ULL,
            FlowContext, ClassOutUc, nullptr, 0);
    } else {
        Ok = UnicornEmu::InvokeGuestFunction(
            Entry.ClassifyFn, InValsUc, InMetaUc, LayerDataUc, 0 /*classifyContext*/,
            7, nullptr, 2u /*DISPATCH_LEVEL*/, 0xFFFFFFFFu, 0x40000ULL,
            FilterUc, FlowContext, nullptr, ClassOutUc);
    }

    Res.Invoked = Ok;
    Res.Status = Ok ? kStatusSuccess : (NTSTATUS)0xC0000001L;
    FwpsClassifyOut0 OutRead{};
    if (UnicornMem::ReadGuestBytes(U, ClassOutUc, &OutRead, sizeof(OutRead))) {
        Res.ActionType = OutRead.ActionType;
        Res.Rights = OutRead.Rights;
        Res.OutContext = OutRead.OutContext;
        Res.FilterId = OutRead.FilterId;
        Res.Flags = OutRead.Flags;
    }

    if (MdlUc) h_IoFreeMdl((_MDL*)MdlUc);
    SafeFreeGuest(NbUc);
    SafeFreeGuest(LayerDataUc);
    SafeFreeGuest(PayloadUc);
    SafeFreeGuest(ClassOutUc);
    SafeFreeGuest(FilterUc);
    SafeFreeGuest(InMetaUc);
    SafeFreeGuest(InValsUc);
    return Res;
}

void h_FwppDPDispatchTableAndGlobalsSet0(uint64_t TableUc) {
    if (!TableUc) return;
    auto* U = CurUc();
    if (!U) return;
    uint8_t Local[0x28] = {};
    if (!UnicornMem::ReadGuestBytes(U, TableUc, Local, sizeof(Local))) return;
    std::lock_guard<std::mutex> G(gWfpMu);
    memcpy(gFwppDpTable, Local, sizeof(Local));
}

void h_FwppEdpDispatchTableAndGlobalsSet0(uint64_t TableUc) {
    if (!TableUc) return;
    auto* U = CurUc();
    if (!U) return;
    uint8_t Local[0x20] = {};
    if (!UnicornMem::ReadGuestBytes(U, TableUc, Local, sizeof(Local))) return;
    std::lock_guard<std::mutex> G(gWfpMu);
    memcpy(gFwppEdpTable, Local, sizeof(Local));
}

void h_FwpsL2DispatchTableAndGlobalsSet0(uint64_t TableUc) {
    if (!TableUc) return;
    auto* U = CurUc();
    if (!U) return;
    uint8_t Local[0x60] = {};
    if (!UnicornMem::ReadGuestBytes(U, TableUc, Local, sizeof(Local))) return;
    std::lock_guard<std::mutex> G(gWfpMu);
    memcpy(gFwpsL2Table, Local, sizeof(Local));
}

void h_FwpsL2DispatchTableClear0() {
    std::lock_guard<std::mutex> G(gWfpMu);
    memset(gFwpsL2Table, 0, sizeof(gFwpsL2Table));
}

void RegisterExports() {
    // 34 WFP exports
    AddWfpExport("FwpsCalloutRegister0", h_FwpsCalloutRegister0);
    AddWfpExport("FwpsCalloutRegister1", h_FwpsCalloutRegister1);
    AddWfpExport("FwpsCalloutRegister2", h_FwpsCalloutRegister2);
    AddWfpExport("FwpsCalloutRegister3", h_FwpsCalloutRegister3);
    AddWfpExport("FwpsCalloutUnregisterById0", h_FwpsCalloutUnregisterById0);
    AddWfpExport("FwpsCalloutUnregisterByKey0", h_FwpsCalloutUnregisterByKey0);
    AddWfpExport("FwpsInjectionHandleCreate0", h_FwpsInjectionHandleCreate0);
    AddWfpExport("FwpsInjectionHandleDestroy0", h_FwpsInjectionHandleDestroy0);
    AddWfpExport("FwpsQueryPacketInjectionState0", h_FwpsQueryPacketInjectionState0);
    AddWfpExport("FwpsInjectNetworkSendAsync0", h_FwpsInjectNetworkSendAsync0);
    AddWfpExport("FwpsInjectNetworkReceiveAsync0", h_FwpsInjectNetworkReceiveAsync0);
    AddWfpExport("FwpsInjectTransportSendAsync0", h_FwpsInjectTransportSendAsync0);
    AddWfpExport("FwpsInjectTransportReceiveAsync0", h_FwpsInjectTransportReceiveAsync0);
    AddWfpExport("FwpsInjectForwardAsync0", h_FwpsInjectForwardAsync0);
    AddWfpExport("FwpsAllocateNetBufferAndNetBufferList0", h_FwpsAllocateNetBufferAndNetBufferList0);
    AddWfpExport("FwpsFreeNetBufferList0", h_FwpsFreeNetBufferList0);
    AddWfpExport("FwpsAllocateCloneNetBufferList0", h_FwpsAllocateCloneNetBufferList0);
    AddWfpExport("FwpsFreeCloneNetBufferList0", h_FwpsFreeCloneNetBufferList0);
    AddWfpExport("FwpsFlowAssociateContext0", h_FwpsFlowAssociateContext0);
    AddWfpExport("FwpsFlowRemoveContext0", h_FwpsFlowRemoveContext0);
    AddWfpExport("FwpsAcquireClassifyHandle0", h_FwpsAcquireClassifyHandle0);
    AddWfpExport("FwpsReleaseClassifyHandle0", h_FwpsReleaseClassifyHandle0);
    AddWfpExport("FwpsApplyModifiedLayerData0", h_FwpsApplyModifiedLayerData0);
    AddWfpExport("FwpsCompleteOperation0", h_FwpsCompleteOperation0);
    AddWfpExport("FwpsRedirectHandleCreate0", h_FwpsRedirectHandleCreate0);
    AddWfpExport("FwpsRedirectHandleDestroy0", h_FwpsRedirectHandleDestroy0);
    AddWfpExport("FwpmEngineOpen0", h_FwpmEngineOpen0);
    AddWfpExport("FwpmEngineClose0", h_FwpmEngineClose0);
    AddWfpExport("FwpmFilterAdd0", h_FwpmFilterAdd0);
    AddWfpExport("FwpmCalloutAdd0", h_FwpmCalloutAdd0);
    AddWfpExport("FwppDPDispatchTableAndGlobalsSet0", h_FwppDPDispatchTableAndGlobalsSet0);
    AddWfpExport("FwppEdpDispatchTableAndGlobalsSet0", h_FwppEdpDispatchTableAndGlobalsSet0);
    AddWfpExport("FwpsL2DispatchTableAndGlobalsSet0", h_FwpsL2DispatchTableAndGlobalsSet0);
    AddWfpExport("FwpsL2DispatchTableClear0", h_FwpsL2DispatchTableClear0);

    // 4 WSK NPI exports
    AddWskExport("WskRegister", h_WskRegister);
    AddWskExport("WskDeregister", h_WskDeregister);
    AddWskExport("WskCaptureProviderNPI", h_WskCaptureProviderNPI);
    AddWskExport("WskReleaseProviderNPI", h_WskReleaseProviderNPI);
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> G(gWfpMu);
        gCallouts.clear();
        gInjectionHandles.clear();
        gRedirectHandles.clear();
        gClassifyHandles.clear();
        gEngineHandles.clear();
        gInjectedNbls.clear();
        gFlowContexts.clear();
        gWfpNbls.clear();
        memset(gFwppDpTable, 0, sizeof(gFwppDpTable));
        memset(gFwppEdpTable, 0, sizeof(gFwppEdpTable));
        memset(gFwpsL2Table, 0, sizeof(gFwpsL2Table));
        gNextCalloutId = 1u;
        gNextWfpHandle = 0x5746500000000001ULL;
    }
    std::lock_guard<std::mutex> G(gWskMu);
    gWskRegistrations.clear();
    gWskDispatchUc = 0;
    memset(gWskSentinels, 0, sizeof(gWskSentinels));
    gNextWskClient = 0x57534B0000000001ULL;
}

void ExportSnapshot(std::ostream& Out) {
    static const char kHex[] = "0123456789abcdef";
    std::lock_guard<std::mutex> G(gWfpMu);
    char Buf[256] = {};
    for (const auto& [Id, Entry] : gCallouts) {
        char GuidHex[33] = {};
        const auto* Raw = (const uint8_t*)&Entry.Key;
        for (size_t I = 0; I < 16; ++I) {
            GuidHex[I * 2] = kHex[(Raw[I] >> 4) & 0xFu];
            GuidHex[I * 2 + 1] = kHex[Raw[I] & 0xFu];
        }
        snprintf(Buf, sizeof(Buf), "wfp_callout\t%u\t%u\t0x%x\t0x%llx\t0x%llx\t0x%llx\t%s\n",
            Id,
            Entry.Version,
            Entry.Flags,
            (unsigned long long)Entry.ClassifyFn,
            (unsigned long long)Entry.NotifyFn,
            (unsigned long long)Entry.FlowDeleteFn,
            GuidHex);
        Out << Buf;
    }
}

void ImportSnapshotRow(
    uint32_t Id,
    uint32_t Version,
    uint32_t Flags,
    uint64_t ClassifyFn,
    uint64_t NotifyFn,
    uint64_t FlowDeleteFn,
    const std::string& GuidHex)
{
    if (!Id) return;
    GUID Key{};
    auto Nib = [](char C) -> int {
        if (C >= '0' && C <= '9') return C - '0';
        if (C >= 'a' && C <= 'f') return C - 'a' + 10;
        if (C >= 'A' && C <= 'F') return C - 'A' + 10;
        return -1;
    };
    if (GuidHex.size() == 32) {
        auto* Raw = (uint8_t*)&Key;
        for (size_t I = 0; I < 16; ++I) {
            int Hi = Nib(GuidHex[I * 2]), Lo = Nib(GuidHex[I * 2 + 1]);
            if (Hi >= 0 && Lo >= 0) Raw[I] = (uint8_t)((Hi << 4) | Lo);
        }
    }
    std::lock_guard<std::mutex> G(gWfpMu);
    gCallouts[Id] = CalloutEntry{ Id, Version, Key, Flags, ClassifyFn, NotifyFn, FlowDeleteFn };
    if (Id >= gNextCalloutId) {
        gNextCalloutId = Id + 1u;
    }
}

} // namespace NetWfpWsk
