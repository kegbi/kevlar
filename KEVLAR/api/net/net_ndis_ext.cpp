#include "api/net/net_ndis_ext.h"
#include "api/net/net_ndis.h"
#include "api/ke/ke_timer.h"
#include "api/mm/mm_mdl.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/registry/virtual_fs.h"
#include "host/providers/provider.h"
#include "include/common.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>

#include <algorithm>
#include <atomic>
#include <cwctype>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

// Note: Local Windows Kits include directory does not contain WDK ndis.h.
// Struct layouts and object type constants follow the public x64 WDK ABI:
//   NDIS_OBJECT_TYPE_GENERIC_OBJECT       = 0x8A (unverified against local WDK header)
//   NDIS_OBJECT_TYPE_CONFIGURATION_OBJECT = 0xA9
//   NET_BUFFER_ALLOCATE_MDL               = PMDL (*)(ULONG* BufferSize)
//   NET_BUFFER_FREE_MDL                   = VOID (*)(PMDL Mdl)

namespace NetNdisExt {
namespace {

constexpr uint32_t kNdisStatusSuccess = 0x00000000u;
constexpr uint32_t kNdisStatusFailure = 0xC0000001u;
constexpr uint32_t kNdisStatusInvalidParam = 0xC000000Du;
constexpr uint32_t kNdisStatusResources = 0xC000009Au;
constexpr uint32_t kNdisStatusBufferTooShort = 0xC0010016u;

constexpr uint8_t kNdisObjTypeGenericObject = 0x8Au;
constexpr uint8_t kNdisObjTypeConfigObject = 0xA9u;
constexpr uint8_t kNdisGenericObjectRev1 = 1u;

constexpr uint64_t kMaxNdisAllocBytes = 64ULL * 1024ULL * 1024ULL;
constexpr uint32_t kMaxSleepMicroseconds = 60u * 1000000u;
constexpr size_t kMaxChainWalk = 4096u;
constexpr size_t kMaxBinaryParamBytes = 0xFFFFu;

constexpr size_t kNblSize = 0xB0u;
constexpr size_t kNbSize = 0xB8u;

// WDK x64 NET_BUFFER_LIST offsets
constexpr size_t kNblOffNext = 0x00u;
constexpr size_t kNblOffFirstNb = 0x08u;
constexpr size_t kNblOffParentNbl = 0x18u;
constexpr size_t kNblOffPoolHandle = 0x20u;

// WDK x64 NET_BUFFER offsets
constexpr size_t kNbOffNext = 0x00u;
constexpr size_t kNbOffCurrentMdl = 0x08u;
constexpr size_t kNbOffCurrentMdlOffset = 0x10u;
constexpr size_t kNbOffDataLength = 0x18u;
constexpr size_t kNbOffMdlChain = 0x20u;
constexpr size_t kNbOffDataOffset = 0x28u;

// NDIS_PARAMETER_TYPE
constexpr uint32_t kNdisParamInteger = 0u;
constexpr uint32_t kNdisParamHexInteger = 1u;
constexpr uint32_t kNdisParamString = 2u;
constexpr uint32_t kNdisParamMultiString = 3u;
constexpr uint32_t kNdisParamBinary = 4u;

#pragma pack(push, 8)
struct NdisObjectHeader {
    uint8_t  Type;
    uint8_t  Revision;
    uint16_t Size;
};

struct NdisGenericObject {
    NdisObjectHeader Header;
    uint32_t         Pad0;
    uint64_t         Caller;
    uint64_t         CallersCaller;
    uint64_t         DriverObject;
};

struct NdisConfigurationObject {
    NdisObjectHeader Header;
    uint32_t         Pad0;
    uint64_t         NdisHandle;
    uint32_t         Flags;
    uint32_t         Pad1;
};

struct NdisUnicodeStr {
    uint16_t Length;
    uint16_t MaximumLength;
    uint32_t Pad0;
    uint64_t Buffer;
};

struct NdisBinaryData {
    uint16_t Length;
    uint16_t Pad0;
    uint32_t Pad1;
    uint64_t Buffer;
};

struct NdisConfigurationParameter {
    uint32_t ParameterType;
    uint32_t Pad0;
    union {
        uint32_t       IntegerData;
        NdisUnicodeStr StringData;
        NdisBinaryData BinaryData;
    } ParameterData;
};
#pragma pack(pop)

static_assert(sizeof(NdisGenericObject) == 0x20, "NDIS_GENERIC_OBJECT x64 size mismatch");
static_assert(sizeof(NdisConfigurationObject) == 0x18, "NDIS_CONFIGURATION_OBJECT x64 size mismatch");
static_assert(sizeof(NdisBinaryData) == 0x10, "BINARY_DATA x64 size mismatch");
static_assert(sizeof(NdisConfigurationParameter) == 0x18, "NDIS_CONFIGURATION_PARAMETER x64 size mismatch");

struct CfgCachedValue {
    ULONG RegType = 0;
    std::vector<uint8_t> Data;
};

struct CfgHandleState {
    std::wstring LocalPath;
    std::unordered_map<std::wstring, CfgCachedValue> Cache;
    std::vector<uint64_t> OwnedParamAllocs;
};

struct RetreatMdlEntry {
    uint64_t DataUc = 0;
    bool OwnedByNdis = false;
    uint64_t CustomFreeHandler = 0;
};

struct CloneNblTrack {
    std::vector<uint64_t> ClonedNbsUc;
};

// Leaf mutexes: never nested, never held across InvokeGuestFunction / Allocate* /
// FreePool / Mm* / Io*Mdl / KeDrainDueTimersOnClockAdvance / NetNdis::*Alloc.
std::mutex gNdisExtMu;
std::mutex gNdisCfgIoMu;

uint64_t gNextCfgHandle = 0x4E44430000000001ULL;
std::atomic<uint32_t> gNextCancelId{ 1u };

std::unordered_set<uint64_t> gGenericObjects;
std::unordered_map<uint64_t, CfgHandleState> gConfigHandles;
std::unordered_map<uint64_t, RetreatMdlEntry> gRetreatMdls;
std::unordered_map<uint64_t, CloneNblTrack> gClonedNbls;

uc_engine* CurUc() {
    auto* U = UnicornThread::GetCurrentEngine();
    return U ? U : UnicornEmu::PrimaryEngine;
}

void SafeFreeGuest(uint64_t Addr) {
    if (!Addr) return;
    auto* U = CurUc();
    if (U && UnicornMem::IsTracked(Addr)) {
        UnicornMem::FreePool(U, Addr);
    }
}

void ZeroGuestBuffer(uc_engine* U, uint64_t Va, size_t Size) {
    if (!U || !Va || Size == 0) return;
    static const uint8_t Zeros[4096] = {};
    size_t Off = 0;
    while (Off < Size) {
        size_t Chunk = (std::min)(Size - Off, sizeof(Zeros));
        UnicornMem::WriteGuestBytes(U, Va + Off, Zeros, Chunk);
        Off += Chunk;
    }
}

std::wstring ToLowerKey(const std::wstring& In) {
    std::wstring Out = In;
    for (wchar_t& Ch : Out) {
        Ch = (wchar_t)std::towlower(Ch);
    }
    return Out;
}

void WriteStatus(uc_engine* U, uint64_t StatusPtr, uint32_t Status) {
    if (U && StatusPtr) {
        UnicornMem::WriteGuestBytes(U, StatusPtr, &Status, sizeof(Status));
    }
}

template <typename Fn>
void AddNdisExtExport(const char* Name, Fn Hook) {
    Provider::AddFuncImpl(Name, Hook);
    std::string Qual = std::string("ndis.sys!") + Name;
    Provider::AddFuncImpl(Qual.c_str(), Hook);
}

// ---------- Memory / GenericObject / CancelId (5) ----------

uint32_t h_NdisAllocateMemoryWithTag(uint64_t VirtualAddressPtr, uint32_t Length, uint32_t Tag) {
    auto* U = CurUc();
    if (!U || !VirtualAddressPtr || Length == 0) return kNdisStatusInvalidParam;
    if ((uint64_t)Length > kMaxNdisAllocBytes) return kNdisStatusResources;

    uint32_t EffTag = Tag ? Tag : 0x5349444Eu;
    uint64_t Ptr = UnicornMem::AllocatePoolWithTag(U, Length, EffTag);
    if (!Ptr) return kNdisStatusResources;
    ZeroGuestBuffer(U, Ptr, Length);

    NetNdis::TrackNdisAlloc(Ptr, Length, EffTag);
    if (!UnicornMem::WriteGuestBytes(U, VirtualAddressPtr, &Ptr, sizeof(Ptr))) {
        NetNdis::UntrackNdisAlloc(Ptr);
        UnicornMem::FreePool(U, Ptr);
        return kNdisStatusInvalidParam;
    }
    return kNdisStatusSuccess;
}

void h_NdisFreeMemoryWithTag(uint64_t VirtualAddress, uint32_t Tag) {
    (void)Tag;
    if (!VirtualAddress) return;
    if (NetNdis::UntrackNdisAlloc(VirtualAddress)) {
        SafeFreeGuest(VirtualAddress);
    }
}

uint64_t h_NdisAllocateGenericObject(uint64_t DriverObject, uint32_t Tag, uint16_t Size) {
    auto* U = CurUc();
    if (!U) return 0;
    size_t Total = sizeof(NdisGenericObject) + (size_t)Size;
    uint32_t EffTag = Tag ? Tag : 0x4F474E4Eu;
    uint64_t Ptr = UnicornMem::AllocatePoolWithTag(U, Total, EffTag);
    if (!Ptr) return 0;

    ZeroGuestBuffer(U, Ptr, Total);
    NdisGenericObject Obj{};
    Obj.Header.Type = kNdisObjTypeGenericObject;
    Obj.Header.Revision = kNdisGenericObjectRev1;
    Obj.Header.Size = (uint16_t)sizeof(NdisGenericObject);
    Obj.DriverObject = DriverObject;
    if (!UnicornMem::WriteGuestBytes(U, Ptr, &Obj, sizeof(Obj))) {
        UnicornMem::FreePool(U, Ptr);
        return 0;
    }

    std::lock_guard<std::mutex> G(gNdisExtMu);
    gGenericObjects.insert(Ptr);
    return Ptr;
}

void h_NdisFreeGenericObject(uint64_t NdisObject) {
    if (!NdisObject) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        Owned = (gGenericObjects.erase(NdisObject) != 0);
    }
    if (Owned) {
        SafeFreeGuest(NdisObject);
    }
}

uint8_t h_NdisGeneratePartialCancelId() {
    uint32_t Cur = gNextCancelId.load(std::memory_order_relaxed);
    for (;;) {
        uint8_t Val = (uint8_t)(Cur & 0xFFu);
        if (Val == 0u) Val = 1u;
        uint32_t Next = (Val == 255u) ? 1u : (uint32_t)(Val + 1u);
        if (gNextCancelId.compare_exchange_weak(Cur, Next, std::memory_order_acq_rel)) {
            return Val;
        }
    }
}

// ---------- Configuration (4) ----------

uint32_t h_NdisOpenConfigurationEx(uint64_t ConfigObjectPtr, uint64_t OutConfigHandlePtr) {
    auto* U = CurUc();
    if (!U || !ConfigObjectPtr || !OutConfigHandlePtr) return kNdisStatusInvalidParam;

    NdisConfigurationObject CfgObj{};
    if (!UnicornMem::ReadGuestBytes(U, ConfigObjectPtr, &CfgObj, sizeof(CfgObj))) {
        return kNdisStatusInvalidParam;
    }
    if (CfgObj.Header.Type != kNdisObjTypeConfigObject || CfgObj.Header.Size < sizeof(NdisConfigurationObject)) {
        return kNdisStatusInvalidParam;
    }

    uint64_t Handle = 0;
    std::wstring VregRoot = VirtualFs::GetVregRoot();
    std::wstring LocalPath;
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        Handle = gNextCfgHandle;
        gNextCfgHandle += 8ULL;
        if (!VregRoot.empty()) {
            if (VregRoot.back() != L'\\' && VregRoot.back() != L'/') {
                VregRoot.push_back(L'\\');
            }
            LocalPath = VregRoot + L"HKEY_LOCAL_MACHINE\\SYSTEM\\CurrentControlSet\\Services\\NdisConfig\\H_" +
                        std::to_wstring(Handle);
        }
        gConfigHandles[Handle] = { LocalPath, {}, {} };
    }

    if (!UnicornMem::WriteGuestBytes(U, OutConfigHandlePtr, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        gConfigHandles.erase(Handle);
        return kNdisStatusInvalidParam;
    }
    return kNdisStatusSuccess;
}

void h_NdisReadConfiguration(
    uint64_t OutStatusPtr, uint64_t OutParamPtr, uint64_t ConfigHandle,
    uint64_t KeywordUsPtr, uint32_t ParameterType) {
    auto* U = CurUc();
    if (!U || !OutStatusPtr) return;
    if (!OutParamPtr || !ConfigHandle || !KeywordUsPtr || ParameterType > kNdisParamBinary) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    std::wstring Keyword;
    if (!UnicornMem::ReadGuestUnicodeString(U, KeywordUsPtr, Keyword) || Keyword.empty()) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }
    const std::wstring KeyLower = ToLowerKey(Keyword);

    bool HandleFound = false;
    bool CacheHit = false;
    std::wstring LocalPath;
    CfgCachedValue Val{};
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        auto It = gConfigHandles.find(ConfigHandle);
        if (It != gConfigHandles.end()) {
            HandleFound = true;
            LocalPath = It->second.LocalPath;
            auto CIt = It->second.Cache.find(KeyLower);
            if (CIt != It->second.Cache.end()) {
                Val = CIt->second;
                CacheHit = true;
            }
        }
    }
    if (!HandleFound) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    if (!CacheHit && !LocalPath.empty()) {
        ULONG StoredType = 0;
        ULONG StoredSize = 0;
        bool ReadOk = false;
        std::vector<uint8_t> Buf;
        bool TooShort = false;
        {
            std::lock_guard<std::mutex> IoG(gNdisCfgIoMu);
            if (VirtualReg::ReadValueRaw(LocalPath, Keyword.c_str(), &StoredType, nullptr, 0, &StoredSize)) {
                if (StoredSize > kMaxBinaryParamBytes && (StoredType == REG_BINARY || ParameterType == kNdisParamBinary)) {
                    TooShort = true;
                } else {
                    Buf.resize(StoredSize);
                    ReadOk = VirtualReg::ReadValueRaw(
                        LocalPath, Keyword.c_str(), &StoredType, StoredSize ? Buf.data() : nullptr, StoredSize, &StoredSize);
                }
            }
        }
        if (TooShort) {
            WriteStatus(U, OutStatusPtr, kNdisStatusBufferTooShort);
            return;
        }
        if (ReadOk) {
            Val.RegType = StoredType;
            Val.Data = std::move(Buf);
            CacheHit = true;
            std::lock_guard<std::mutex> G(gNdisExtMu);
            auto It = gConfigHandles.find(ConfigHandle);
            if (It != gConfigHandles.end()) {
                It->second.Cache[KeyLower] = Val;
            }
        }
    }

    if (!CacheHit) {
        WriteStatus(U, OutStatusPtr, kNdisStatusFailure);
        return;
    }

    NdisConfigurationParameter Param{};
    Param.ParameterType = ParameterType;
    uint64_t ExtraBufUc = 0;

    if (ParameterType == kNdisParamInteger || ParameterType == kNdisParamHexInteger) {
        uint32_t Num = 0;
        if (Val.Data.size() >= sizeof(uint32_t) && Val.RegType == REG_DWORD) {
            memcpy(&Num, Val.Data.data(), sizeof(Num));
        } else if (Val.Data.size() >= sizeof(wchar_t)) {
            std::wstring S(reinterpret_cast<const wchar_t*>(Val.Data.data()), Val.Data.size() / sizeof(wchar_t));
            int Base = (ParameterType == kNdisParamHexInteger) ? 16 : 10;
            try {
                Num = (uint32_t)std::stoul(S, nullptr, Base);
            } catch (...) {
                Num = 0;
            }
        }
        Param.ParameterData.IntegerData = Num;
    } else if (ParameterType == kNdisParamString || ParameterType == kNdisParamMultiString) {
        size_t LogicalBytes = Val.Data.size();
        if (ParameterType == kNdisParamString && LogicalBytes >= 2u) {
            uint16_t LastCh = 0;
            memcpy(&LastCh, Val.Data.data() + LogicalBytes - 2u, 2u);
            if (LastCh == 0u) LogicalBytes -= 2u;
        }
        size_t PadBytes = 2u;
        if (ParameterType == kNdisParamMultiString) {
            bool EndsDoubleNull = (LogicalBytes >= 4u &&
                Val.Data[LogicalBytes - 4] == 0 && Val.Data[LogicalBytes - 3] == 0 &&
                Val.Data[LogicalBytes - 2] == 0 && Val.Data[LogicalBytes - 1] == 0);
            PadBytes = EndsDoubleNull ? 0u : 4u;
        }
        if (LogicalBytes > kMaxBinaryParamBytes || (LogicalBytes + PadBytes) > kMaxBinaryParamBytes) {
            WriteStatus(U, OutStatusPtr, kNdisStatusBufferTooShort);
            return;
        }
        size_t AllocBytes = LogicalBytes + PadBytes;
        if (AllocBytes > 0) {
            ExtraBufUc = UnicornMem::AllocatePoolWithTag(U, AllocBytes, 0x43444E4Eu);
            if (!ExtraBufUc) {
                WriteStatus(U, OutStatusPtr, kNdisStatusResources);
                return;
            }
            ZeroGuestBuffer(U, ExtraBufUc, AllocBytes);
            if (LogicalBytes > 0) {
                UnicornMem::WriteGuestBytes(U, ExtraBufUc, Val.Data.data(), LogicalBytes);
            }
        }
        Param.ParameterData.StringData.Length = (uint16_t)LogicalBytes;
        Param.ParameterData.StringData.MaximumLength = (uint16_t)AllocBytes;
        Param.ParameterData.StringData.Buffer = ExtraBufUc;
    } else if (ParameterType == kNdisParamBinary) {
        if (Val.Data.size() > kMaxBinaryParamBytes) {
            WriteStatus(U, OutStatusPtr, kNdisStatusBufferTooShort);
            return;
        }
        if (!Val.Data.empty()) {
            ExtraBufUc = UnicornMem::AllocatePoolWithTag(U, Val.Data.size(), 0x43444E4Eu);
            if (!ExtraBufUc) {
                WriteStatus(U, OutStatusPtr, kNdisStatusResources);
                return;
            }
            UnicornMem::WriteGuestBytes(U, ExtraBufUc, Val.Data.data(), Val.Data.size());
        }
        Param.ParameterData.BinaryData.Length = (uint16_t)Val.Data.size();
        Param.ParameterData.BinaryData.Buffer = ExtraBufUc;
    }

    uint64_t ParamUc = UnicornMem::AllocatePoolWithTag(U, sizeof(Param), 0x43444E4Eu);
    if (!ParamUc) {
        SafeFreeGuest(ExtraBufUc);
        WriteStatus(U, OutStatusPtr, kNdisStatusResources);
        return;
    }
    if (!UnicornMem::WriteGuestBytes(U, ParamUc, &Param, sizeof(Param)) ||
        !UnicornMem::WriteGuestBytes(U, OutParamPtr, &ParamUc, sizeof(ParamUc))) {
        SafeFreeGuest(ParamUc);
        SafeFreeGuest(ExtraBufUc);
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    bool Recorded = false;
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        auto It = gConfigHandles.find(ConfigHandle);
        if (It != gConfigHandles.end()) {
            It->second.OwnedParamAllocs.push_back(ParamUc);
            if (ExtraBufUc) It->second.OwnedParamAllocs.push_back(ExtraBufUc);
            Recorded = true;
        }
    }
    if (!Recorded) {
        uint64_t Zero = 0;
        UnicornMem::WriteGuestBytes(U, OutParamPtr, &Zero, sizeof(Zero));
        SafeFreeGuest(ParamUc);
        SafeFreeGuest(ExtraBufUc);
        WriteStatus(U, OutStatusPtr, kNdisStatusFailure);
        return;
    }
    WriteStatus(U, OutStatusPtr, kNdisStatusSuccess);
}

void h_NdisWriteConfiguration(
    uint64_t OutStatusPtr, uint64_t ConfigHandle, uint64_t KeywordUsPtr, uint64_t ParamPtr) {
    auto* U = CurUc();
    if (!U || !OutStatusPtr) return;
    if (!ConfigHandle || !KeywordUsPtr || !ParamPtr) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    std::wstring Keyword;
    if (!UnicornMem::ReadGuestUnicodeString(U, KeywordUsPtr, Keyword) || Keyword.empty()) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    NdisConfigurationParameter Param{};
    if (!UnicornMem::ReadGuestBytes(U, ParamPtr, &Param, sizeof(Param))) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    CfgCachedValue Val{};
    if (Param.ParameterType == kNdisParamInteger || Param.ParameterType == kNdisParamHexInteger) {
        Val.RegType = REG_DWORD;
        Val.Data.resize(sizeof(uint32_t));
        memcpy(Val.Data.data(), &Param.ParameterData.IntegerData, sizeof(uint32_t));
    } else if (Param.ParameterType == kNdisParamString) {
        Val.RegType = REG_SZ;
        uint16_t Len = Param.ParameterData.StringData.Length;
        if (Len > 0 && Param.ParameterData.StringData.Buffer) {
            Val.Data.resize(Len);
            if (!UnicornMem::ReadGuestBytes(U, Param.ParameterData.StringData.Buffer, Val.Data.data(), Len)) {
                WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
                return;
            }
        }
        bool HasNull = (Val.Data.size() >= 2u && Val.Data[Val.Data.size() - 2] == 0 && Val.Data[Val.Data.size() - 1] == 0);
        if (!HasNull) {
            Val.Data.push_back(0);
            Val.Data.push_back(0);
        }
    } else if (Param.ParameterType == kNdisParamMultiString) {
        Val.RegType = REG_MULTI_SZ;
        uint16_t Len = Param.ParameterData.StringData.Length;
        if (Len > 0 && Param.ParameterData.StringData.Buffer) {
            Val.Data.resize(Len);
            if (!UnicornMem::ReadGuestBytes(U, Param.ParameterData.StringData.Buffer, Val.Data.data(), Len)) {
                WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
                return;
            }
        }
    } else if (Param.ParameterType == kNdisParamBinary) {
        Val.RegType = REG_BINARY;
        uint16_t Len = Param.ParameterData.BinaryData.Length;
        if (Len > 0) {
            if (!Param.ParameterData.BinaryData.Buffer) {
                WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
                return;
            }
            Val.Data.resize(Len);
            if (!UnicornMem::ReadGuestBytes(U, Param.ParameterData.BinaryData.Buffer, Val.Data.data(), Len)) {
                WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
                return;
            }
        }
    } else {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    std::wstring LocalPath;
    bool Found = false;
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        auto It = gConfigHandles.find(ConfigHandle);
        if (It != gConfigHandles.end()) {
            Found = true;
            LocalPath = It->second.LocalPath;
            It->second.Cache[ToLowerKey(Keyword)] = Val;
        }
    }
    if (!Found) {
        WriteStatus(U, OutStatusPtr, kNdisStatusInvalidParam);
        return;
    }

    if (!LocalPath.empty()) {
        std::lock_guard<std::mutex> IoG(gNdisCfgIoMu);
        VirtualReg::WriteValueToFile(
            LocalPath, Keyword.c_str(), Val.RegType, Val.Data.empty() ? nullptr : Val.Data.data(), (ULONG)Val.Data.size());
    }
    WriteStatus(U, OutStatusPtr, kNdisStatusSuccess);
}

void h_NdisCloseConfiguration(uint64_t ConfigHandle) {
    if (!ConfigHandle) return;
    std::vector<uint64_t> Allocs;
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        auto It = gConfigHandles.find(ConfigHandle);
        if (It == gConfigHandles.end()) return;
        Allocs = std::move(It->second.OwnedParamAllocs);
        gConfigHandles.erase(It);
    }
    for (uint64_t A : Allocs) {
        SafeFreeGuest(A);
    }
}

// ---------- Retreat / Advance / Sleep / Clone (7) ----------

bool ReadNbFields(uc_engine* U, uint64_t Nb, uint64_t& CurMdl, uint32_t& CurOff, uint32_t& DataLen, uint64_t& MdlChain, uint32_t& DataOff) {
    return UnicornMem::ReadGuestBytes(U, Nb + kNbOffCurrentMdl, &CurMdl, 8) &&
           UnicornMem::ReadGuestBytes(U, Nb + kNbOffCurrentMdlOffset, &CurOff, 4) &&
           UnicornMem::ReadGuestBytes(U, Nb + kNbOffDataLength, &DataLen, 4) &&
           UnicornMem::ReadGuestBytes(U, Nb + kNbOffMdlChain, &MdlChain, 8) &&
           UnicornMem::ReadGuestBytes(U, Nb + kNbOffDataOffset, &DataOff, 4);
}

void WriteNbFields(uc_engine* U, uint64_t Nb, uint64_t CurMdl, uint32_t CurOff, uint32_t DataLen, uint64_t MdlChain, uint32_t DataOff) {
    UnicornMem::WriteGuestBytes(U, Nb + kNbOffCurrentMdl, &CurMdl, 8);
    UnicornMem::WriteGuestBytes(U, Nb + kNbOffCurrentMdlOffset, &CurOff, 4);
    UnicornMem::WriteGuestBytes(U, Nb + kNbOffDataLength, &DataLen, 4);
    UnicornMem::WriteGuestBytes(U, Nb + kNbOffMdlChain, &MdlChain, 8);
    UnicornMem::WriteGuestBytes(U, Nb + kNbOffDataOffset, &DataOff, 4);
}

void CleanupRetreatMdl(uint64_t MdlUc, uint64_t DataUc, bool OwnedByNdis, uint64_t FreeHandler) {
    if (OwnedByNdis) {
        h_IoFreeMdl((PMDL)MdlUc);
        SafeFreeGuest(DataUc);
    } else if (FreeHandler != 0) {
        UnicornEmu::InvokeGuestFunction(FreeHandler, MdlUc, 0, 0, 0, 1, nullptr);
    } else {
        h_IoFreeMdl((PMDL)MdlUc);
    }
}

uint32_t h_NdisRetreatNetBufferDataStart(
    uint64_t NetBuffer, uint32_t DataOffsetDelta, uint32_t DataBackFill,
    uint64_t AllocateMdlHandler, uint64_t FreeMdlHandler) {
    auto* U = CurUc();
    if (!U || !NetBuffer) return kNdisStatusInvalidParam;
    if (DataOffsetDelta == 0) return kNdisStatusSuccess;

    uint64_t CurMdl = 0, MdlChain = 0;
    uint32_t CurOff = 0, DataLen = 0, DataOff = 0;
    if (!ReadNbFields(U, NetBuffer, CurMdl, CurOff, DataLen, MdlChain, DataOff)) {
        return kNdisStatusInvalidParam;
    }

    // Fast backfill path inside CurrentMdl
    if (CurMdl && DataOffsetDelta <= CurOff) {
        CurOff -= DataOffsetDelta;
        DataOff = (DataOff >= DataOffsetDelta) ? (DataOff - DataOffsetDelta) : 0u;
        DataLen += DataOffsetDelta;
        WriteNbFields(U, NetBuffer, CurMdl, CurOff, DataLen, MdlChain, DataOff);
        return kNdisStatusSuccess;
    }

    // Mid-chain walk backwards across preceding MDLs
    std::vector<std::pair<uint64_t, uint32_t>> Preceding;
    uint64_t AvailBefore = CurOff;
    if (MdlChain && CurMdl && MdlChain != CurMdl) {
        uint64_t Walk = MdlChain;
        for (size_t I = 0; Walk && Walk != CurMdl && I < kMaxChainWalk; ++I) {
            _MDL MdlCopy{};
            if (!UnicornMem::ReadGuestBytes(U, Walk, &MdlCopy, sizeof(MdlCopy))) break;
            Preceding.push_back({ Walk, MdlCopy.ByteCount });
            AvailBefore += MdlCopy.ByteCount;
            Walk = (uint64_t)MdlCopy.Next;
        }
        if (Walk == CurMdl && AvailBefore >= DataOffsetDelta) {
            uint32_t Rem = DataOffsetDelta - CurOff;
            uint64_t NewCur = CurMdl;
            uint32_t NewOff = 0;
            for (auto It = Preceding.rbegin(); It != Preceding.rend(); ++It) {
                if (Rem <= It->second) {
                    NewCur = It->first;
                    NewOff = It->second - Rem;
                    Rem = 0;
                    break;
                }
                Rem -= It->second;
            }
            if (Rem == 0) {
                DataOff = (DataOff >= DataOffsetDelta) ? (DataOff - DataOffsetDelta) : 0u;
                DataLen += DataOffsetDelta;
                WriteNbFields(U, NetBuffer, NewCur, NewOff, DataLen, MdlChain, DataOff);
                return kNdisStatusSuccess;
            }
        }
    }

    // Slow path: allocate and prepend a new MDL outside all locks
    uint64_t NeedAlloc = (DataOffsetDelta > AvailBefore) ? (DataOffsetDelta - AvailBefore) : DataOffsetDelta;
    uint64_t AllocSize64 = NeedAlloc + (uint64_t)DataBackFill;
    if (AllocSize64 == 0 || AllocSize64 > kMaxNdisAllocBytes) {
        return kNdisStatusResources;
    }
    uint32_t AllocSize = (uint32_t)AllocSize64;

    uint64_t NewMdlUc = 0;
    uint64_t NewDataUc = 0;
    bool OwnedByNdis = false;

    if (AllocateMdlHandler != 0) {
        uint64_t SizeArgUc = UnicornMem::AllocatePoolWithTag(U, sizeof(uint32_t), 0x42524E4Eu);
        if (!SizeArgUc) return kNdisStatusResources;
        UnicornMem::WriteGuestBytes(U, SizeArgUc, &AllocSize, sizeof(AllocSize));
        uint64_t RetVal = 0;
        bool Ok = UnicornEmu::InvokeGuestFunction(AllocateMdlHandler, SizeArgUc, 0, 0, 0, 1, &RetVal);
        SafeFreeGuest(SizeArgUc);
        if (!Ok || !RetVal) return kNdisStatusResources;
        NewMdlUc = RetVal;
    } else {
        NewDataUc = UnicornMem::AllocatePoolWithTag(U, AllocSize, 0x42524E4Eu);
        if (!NewDataUc) return kNdisStatusResources;
        ZeroGuestBuffer(U, NewDataUc, AllocSize);
        PMDL MdlPtr = h_IoAllocateMdl((PVOID)NewDataUc, AllocSize, FALSE, FALSE, nullptr);
        if (!MdlPtr) {
            SafeFreeGuest(NewDataUc);
            return kNdisStatusResources;
        }
        h_MmBuildMdlForNonPagedPool(MdlPtr);
        NewMdlUc = (uint64_t)MdlPtr;
        OwnedByNdis = true;
    }

    _MDL NewMdlCopy{};
    if (!UnicornMem::ReadGuestBytes(U, NewMdlUc, &NewMdlCopy, sizeof(NewMdlCopy)) || NewMdlCopy.ByteCount < NeedAlloc) {
        CleanupRetreatMdl(NewMdlUc, NewDataUc, OwnedByNdis, FreeMdlHandler);
        return kNdisStatusResources;
    }

    // Link new MDL at head of chain before registering it
    if (!UnicornMem::WriteGuestBytes(U, NewMdlUc, &MdlChain, sizeof(MdlChain))) {
        CleanupRetreatMdl(NewMdlUc, NewDataUc, OwnedByNdis, FreeMdlHandler);
        return kNdisStatusInvalidParam;
    }
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        gRetreatMdls[NewMdlUc] = { NewDataUc, OwnedByNdis, OwnedByNdis ? 0 : FreeMdlHandler };
    }

    uint32_t NewOff = NewMdlCopy.ByteCount - (uint32_t)NeedAlloc;
    WriteNbFields(U, NetBuffer, NewMdlUc, NewOff, DataLen + DataOffsetDelta, NewMdlUc, NewOff);
    return kNdisStatusSuccess;
}

void h_NdisAdvanceNetBufferDataStart(uint64_t NetBuffer, uint32_t DataOffsetDelta, uint8_t FreeMdl, uint64_t FreeMdlHandler) {
    auto* U = CurUc();
    if (!U || !NetBuffer || DataOffsetDelta == 0) return;

    uint64_t CurMdl = 0, MdlChain = 0;
    uint32_t CurOff = 0, DataLen = 0, DataOff = 0;
    if (!ReadNbFields(U, NetBuffer, CurMdl, CurOff, DataLen, MdlChain, DataOff)) return;

    uint32_t Rem = DataOffsetDelta;
    uint64_t WalkMdl = CurMdl;
    uint32_t WalkOff = CurOff;
    for (size_t I = 0; WalkMdl && Rem > 0 && I < kMaxChainWalk; ++I) {
        _MDL MdlCopy{};
        if (!UnicornMem::ReadGuestBytes(U, WalkMdl, &MdlCopy, sizeof(MdlCopy))) break;
        uint32_t Avail = (WalkOff < MdlCopy.ByteCount) ? (MdlCopy.ByteCount - WalkOff) : 0u;
        if (Rem < Avail) {
            WalkOff += Rem;
            Rem = 0;
        } else if (Rem == Avail) {
            if (MdlCopy.Next) {
                WalkMdl = (uint64_t)MdlCopy.Next;
                WalkOff = 0;
            } else {
                WalkOff = MdlCopy.ByteCount;
            }
            Rem = 0;
        } else {
            Rem -= Avail;
            WalkMdl = (uint64_t)MdlCopy.Next;
            WalkOff = 0;
        }
    }

    uint32_t NewDataLen = (DataLen >= DataOffsetDelta) ? (DataLen - DataOffsetDelta) : 0u;
    uint32_t NewDataOff = DataOff + DataOffsetDelta;
    uint64_t NewMdlChain = MdlChain;

    std::vector<std::pair<uint64_t, RetreatMdlEntry>> ToFree;
    if (FreeMdl != 0) {
        while (NewMdlChain && NewMdlChain != WalkMdl) {
            _MDL HeadCopy{};
            if (!UnicornMem::ReadGuestBytes(U, NewMdlChain, &HeadCopy, sizeof(HeadCopy))) break;

            RetreatMdlEntry Entry{};
            bool IsTracked = false;
            {
                std::lock_guard<std::mutex> G(gNdisExtMu);
                auto It = gRetreatMdls.find(NewMdlChain);
                if (It != gRetreatMdls.end()) {
                    Entry = It->second;
                    gRetreatMdls.erase(It);
                    IsTracked = true;
                }
            }
            if (!IsTracked) break;

            uint64_t Popped = NewMdlChain;
            NewMdlChain = (uint64_t)HeadCopy.Next;
            NewDataOff = (NewDataOff >= HeadCopy.ByteCount) ? (NewDataOff - HeadCopy.ByteCount) : 0u;
            ToFree.push_back({ Popped, Entry });
        }
    }

    WriteNbFields(U, NetBuffer, WalkMdl, WalkOff, NewDataLen, NewMdlChain, NewDataOff);

    for (const auto& [MdlUc, Entry] : ToFree) {
        CleanupRetreatMdl(MdlUc, Entry.DataUc, Entry.OwnedByNdis, FreeMdlHandler ? FreeMdlHandler : Entry.CustomFreeHandler);
    }
}

uint32_t h_NdisRetreatNetBufferListDataStart(
    uint64_t NetBufferList, uint32_t DataOffsetDelta, uint32_t DataBackFill,
    uint64_t AllocateMdlHandler, uint64_t FreeMdlHandler) {
    auto* U = CurUc();
    if (!U || !NetBufferList) return kNdisStatusInvalidParam;

    std::vector<uint64_t> Nbs;
    uint64_t Cur = 0;
    if (!UnicornMem::ReadGuestBytes(U, NetBufferList + kNblOffFirstNb, &Cur, 8)) return kNdisStatusInvalidParam;
    for (size_t I = 0; Cur && I < kMaxChainWalk; ++I) {
        Nbs.push_back(Cur);
        uint64_t Next = 0;
        if (!UnicornMem::ReadGuestBytes(U, Cur + kNbOffNext, &Next, 8)) break;
        Cur = Next;
    }

    for (size_t I = 0; I < Nbs.size(); ++I) {
        uint32_t St = h_NdisRetreatNetBufferDataStart(Nbs[I], DataOffsetDelta, DataBackFill, AllocateMdlHandler, FreeMdlHandler);
        if (St != kNdisStatusSuccess) {
            for (size_t J = I; J > 0; --J) {
                h_NdisAdvanceNetBufferDataStart(Nbs[J - 1], DataOffsetDelta, 1u, FreeMdlHandler);
            }
            return St;
        }
    }
    return kNdisStatusSuccess;
}

void h_NdisAdvanceNetBufferListDataStart(uint64_t NetBufferList, uint32_t DataOffsetDelta, uint8_t FreeMdl, uint64_t FreeMdlHandler) {
    auto* U = CurUc();
    if (!U || !NetBufferList) return;

    uint64_t Cur = 0;
    if (!UnicornMem::ReadGuestBytes(U, NetBufferList + kNblOffFirstNb, &Cur, 8)) return;
    for (size_t I = 0; Cur && I < kMaxChainWalk; ++I) {
        uint64_t Next = 0;
        UnicornMem::ReadGuestBytes(U, Cur + kNbOffNext, &Next, 8);
        h_NdisAdvanceNetBufferDataStart(Cur, DataOffsetDelta, FreeMdl, FreeMdlHandler);
        Cur = Next;
    }
}

void h_NdisMSleep(uint32_t MicrosecondsToSleep) {
    uint32_t Capped = (std::min)(MicrosecondsToSleep, kMaxSleepMicroseconds);
    AdvanceVirtualSleep100Ns((int64_t)Capped * 10LL);
    KeDrainDueTimersOnClockAdvance(50);
}

uint64_t h_NdisAllocateCloneNetBufferList(
    uint64_t OriginalNbl, uint64_t NetBufferListPoolHandle,
    uint64_t NetBufferPoolHandle, uint32_t AllocateCloneFlags) {
    (void)NetBufferPoolHandle;
    (void)AllocateCloneFlags;
    auto* U = CurUc();
    if (!U || !OriginalNbl) return 0;

    uint64_t CloneNbl = UnicornMem::AllocatePoolWithTag(U, kNblSize, 0x4C434E4Eu);
    if (!CloneNbl) return 0;
    ZeroGuestBuffer(U, CloneNbl, kNblSize);
    UnicornMem::WriteGuestBytes(U, CloneNbl + kNblOffParentNbl, &OriginalNbl, 8);
    UnicornMem::WriteGuestBytes(U, CloneNbl + kNblOffPoolHandle, &NetBufferListPoolHandle, 8);

    std::vector<uint64_t> ClonedNbs;
    uint64_t OrigNb = 0;
    uint64_t PrevCloneNb = 0;
    UnicornMem::ReadGuestBytes(U, OriginalNbl + kNblOffFirstNb, &OrigNb, 8);

    for (size_t I = 0; OrigNb && I < kMaxChainWalk; ++I) {
        uint8_t NbBuf[kNbSize] = {};
        if (!UnicornMem::ReadGuestBytes(U, OrigNb, NbBuf, sizeof(NbBuf))) break;
        uint64_t NextOrigNb = 0;
        memcpy(&NextOrigNb, NbBuf + kNbOffNext, 8);

        uint64_t CloneNb = UnicornMem::AllocatePoolWithTag(U, kNbSize, 0x42434E4Eu);
        if (!CloneNb) {
            for (uint64_t B : ClonedNbs) SafeFreeGuest(B);
            SafeFreeGuest(CloneNbl);
            return 0;
        }
        uint64_t ZeroNext = 0;
        memcpy(NbBuf + kNbOffNext, &ZeroNext, 8);
        UnicornMem::WriteGuestBytes(U, CloneNb, NbBuf, sizeof(NbBuf));

        if (!PrevCloneNb) {
            UnicornMem::WriteGuestBytes(U, CloneNbl + kNblOffFirstNb, &CloneNb, 8);
        } else {
            UnicornMem::WriteGuestBytes(U, PrevCloneNb + kNbOffNext, &CloneNb, 8);
        }
        PrevCloneNb = CloneNb;
        ClonedNbs.push_back(CloneNb);
        OrigNb = NextOrigNb;
    }

    std::lock_guard<std::mutex> G(gNdisExtMu);
    gClonedNbls[CloneNbl] = { std::move(ClonedNbs) };
    return CloneNbl;
}

void h_NdisFreeCloneNetBufferList(uint64_t CloneNetBufferList, uint32_t FreeCloneFlags) {
    (void)FreeCloneFlags;
    if (!CloneNetBufferList) return;
    CloneNblTrack Trk;
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        auto It = gClonedNbls.find(CloneNetBufferList);
        if (It == gClonedNbls.end()) return;
        Trk = std::move(It->second);
        gClonedNbls.erase(It);
    }
    for (uint64_t Nb : Trk.ClonedNbsUc) SafeFreeGuest(Nb);
    SafeFreeGuest(CloneNetBufferList);
}

} // namespace

void RegisterExports() {
    AddNdisExtExport("NdisAllocateMemoryWithTag", h_NdisAllocateMemoryWithTag);
    AddNdisExtExport("NdisFreeMemoryWithTag", h_NdisFreeMemoryWithTag);
    AddNdisExtExport("NdisAllocateGenericObject", h_NdisAllocateGenericObject);
    AddNdisExtExport("NdisFreeGenericObject", h_NdisFreeGenericObject);
    AddNdisExtExport("NdisGeneratePartialCancelId", h_NdisGeneratePartialCancelId);
    AddNdisExtExport("NdisOpenConfigurationEx", h_NdisOpenConfigurationEx);
    AddNdisExtExport("NdisReadConfiguration", h_NdisReadConfiguration);
    AddNdisExtExport("NdisWriteConfiguration", h_NdisWriteConfiguration);
    AddNdisExtExport("NdisCloseConfiguration", h_NdisCloseConfiguration);
    AddNdisExtExport("NdisRetreatNetBufferDataStart", h_NdisRetreatNetBufferDataStart);
    AddNdisExtExport("NdisAdvanceNetBufferDataStart", h_NdisAdvanceNetBufferDataStart);
    AddNdisExtExport("NdisRetreatNetBufferListDataStart", h_NdisRetreatNetBufferListDataStart);
    AddNdisExtExport("NdisAdvanceNetBufferListDataStart", h_NdisAdvanceNetBufferListDataStart);
    AddNdisExtExport("NdisMSleep", h_NdisMSleep);
    AddNdisExtExport("NdisAllocateCloneNetBufferList", h_NdisAllocateCloneNetBufferList);
    AddNdisExtExport("NdisFreeCloneNetBufferList", h_NdisFreeCloneNetBufferList);
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> G(gNdisExtMu);
        gGenericObjects.clear();
        gConfigHandles.clear();
        gRetreatMdls.clear();
        gClonedNbls.clear();
        gNextCfgHandle = 0x4E44430000000001ULL;
    }
    gNextCancelId.store(1u, std::memory_order_release);
}

} // namespace NetNdisExt
