#include "include/common.h"
#include "api/etw/pcw_counters.h"
#include "host/providers/provider.h"

#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr NTSTATUS kStatusSuccess          = (NTSTATUS)0x00000000L;
constexpr NTSTATUS kStatusInvalidHandle    = (NTSTATUS)0xC0000008L;
constexpr NTSTATUS kStatusInvalidParameter = (NTSTATUS)0xC000000DL;
constexpr NTSTATUS kStatusBadVersion       = (NTSTATUS)0xC00000F0L;

constexpr uint32_t kPcwVersion1            = 0x100u;
constexpr uint32_t kPcwVersion2            = 0x200u;
constexpr uint32_t kPcwRegSiloNeutral      = 1u;

constexpr uint32_t kMaxPcwDescriptors      = 1024u;
constexpr uint32_t kMaxPcwDataCount        = 256u;
constexpr size_t   kMaxPcwBlockBytes       = 64u * 1024u;
constexpr size_t   kMaxPcwTotalBytes       = 1024u * 1024u;

constexpr uint64_t kPcwRegHandleBase       = 0x5043575200000001ULL;
constexpr uint64_t kPcwInstHandleBase      = 0x5043574900000001ULL;

#pragma pack(push, 8)
struct GuestPcwCounterDescriptor {
    uint16_t Id;
    uint16_t StructIndex;
    uint16_t Offset;
    uint16_t Size;
};
struct GuestPcwRegistrationInfo {
    uint32_t Version;
    uint32_t Padding0;
    uint64_t Name;
    uint32_t CounterCount;
    uint32_t Padding1;
    uint64_t Counters;
    uint64_t Callback;
    uint64_t CallbackContext;
    uint32_t Flags;
    uint32_t Padding2;
};
struct GuestPcwData {
    uint64_t Data;
    uint32_t Size;
    uint32_t Reserved;
};
#pragma pack(pop)

static_assert(sizeof(GuestPcwCounterDescriptor) == 0x08, "_PCW_COUNTER_DESCRIPTOR size mismatch");
static_assert(sizeof(GuestPcwRegistrationInfo) == 0x38, "_PCW_REGISTRATION_INFORMATION size mismatch");
static_assert(offsetof(GuestPcwRegistrationInfo, Flags) == 0x30, "_PCW_REGISTRATION_INFORMATION.Flags offset mismatch");
static_assert(sizeof(GuestPcwData) == 0x10, "_PCW_DATA size mismatch");

struct PcwRegistrationState {
    std::wstring Name;
    uint32_t Version = 0;
    uint32_t Flags = 0;
    uint64_t CallbackUc = 0;
    uint64_t CallbackCtxUc = 0;
    std::vector<GuestPcwCounterDescriptor> Descriptors;
    std::unordered_set<uint64_t> ChildInstances;
};

struct PcwInstanceState {
    uint64_t ParentRegHandle = 0;
    std::wstring Name;
    std::vector<std::vector<uint8_t>> Blocks;
};

// Leaf mutex: never nested, never held across guest callbacks or memory allocation hooks.
std::mutex gPcwMu;
uint64_t gNextPcwRegHandle = kPcwRegHandleBase;
uint64_t gNextPcwInstHandle = kPcwInstHandleBase;
std::unordered_map<uint64_t, PcwRegistrationState> gPcwRegs;
std::unordered_map<uint64_t, PcwInstanceState> gPcwInstances;

uc_engine* ActiveUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool ReadPcwDataBlocks(
    uc_engine* Uc,
    uint32_t Count,
    uint64_t DataPtr,
    std::vector<std::vector<uint8_t>>& OutBlocks,
    bool SnapshotData) {
    OutBlocks.clear();
    if (Count > kMaxPcwDataCount)
        return false;
    if (Count == 0)
        return true;
    if (!DataPtr)
        return false;

    const size_t ArrayBytes = (size_t)Count * sizeof(GuestPcwData);
    if (DataPtr + ArrayBytes < DataPtr)
        return false;

    std::vector<GuestPcwData> Descs(Count);
    if (!UnicornMem::ReadGuestBytes(Uc, DataPtr, Descs.data(), ArrayBytes))
        return false;

    size_t TotalBytes = 0;
    if (SnapshotData)
        OutBlocks.reserve(Count);

    for (uint32_t I = 0; I < Count; ++I) {
        const auto& D = Descs[I];
        if (D.Size > kMaxPcwBlockBytes)
            return false;
        if (TotalBytes + (size_t)D.Size < TotalBytes || TotalBytes + (size_t)D.Size > kMaxPcwTotalBytes)
            return false;
        TotalBytes += (size_t)D.Size;

        if (D.Size > 0) {
            if (!D.Data || D.Data + (uint64_t)D.Size < D.Data)
                return false;
            std::vector<uint8_t> Block(D.Size);
            if (!UnicornMem::ReadGuestBytes(Uc, D.Data, Block.data(), D.Size))
                return false;
            if (SnapshotData)
                OutBlocks.push_back(std::move(Block));
        } else if (SnapshotData) {
            OutBlocks.emplace_back();
        }
    }
    return true;
}

NTSTATUS h_PcwRegister(uint64_t RegistrationOutPtr, uint64_t InfoPtr) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !RegistrationOutPtr || !InfoPtr)
        return kStatusInvalidParameter;

    GuestPcwRegistrationInfo Info{};
    constexpr size_t kPcwV1PrefixBytes = offsetof(GuestPcwRegistrationInfo, Flags);
    if (!UnicornMem::ReadGuestBytes(Uc, InfoPtr, &Info, kPcwV1PrefixBytes))
        return kStatusInvalidParameter;

    if (Info.Version != kPcwVersion1 && Info.Version != kPcwVersion2)
        return kStatusBadVersion;

    uint32_t Flags = 0u;
    if (Info.Version == kPcwVersion2) {
        if (!UnicornMem::ReadGuestBytes(Uc, InfoPtr + kPcwV1PrefixBytes, &Flags, sizeof(Flags)))
            return kStatusInvalidParameter;
        if ((Flags & ~kPcwRegSiloNeutral) != 0u)
            return kStatusInvalidParameter;
    }

    std::wstring Name;
    if (!Info.Name || !UnicornMem::ReadGuestUnicodeString(Uc, Info.Name, Name))
        return kStatusInvalidParameter;

    if (Info.CounterCount > kMaxPcwDescriptors)
        return kStatusInvalidParameter;

    std::vector<GuestPcwCounterDescriptor> Descriptors;
    if (Info.CounterCount > 0) {
        if (!Info.Counters)
            return kStatusInvalidParameter;
        size_t DescBytes = (size_t)Info.CounterCount * sizeof(GuestPcwCounterDescriptor);
        if (Info.Counters + DescBytes < Info.Counters)
            return kStatusInvalidParameter;
        Descriptors.resize(Info.CounterCount);
        if (!UnicornMem::ReadGuestBytes(Uc, Info.Counters, Descriptors.data(), DescBytes))
            return kStatusInvalidParameter;
    }

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> Guard(gPcwMu);
        Handle = gNextPcwRegHandle++;
        PcwRegistrationState State{};
        State.Name = std::move(Name);
        State.Version = Info.Version;
        State.Flags = Flags;
        State.CallbackUc = Info.Callback;
        State.CallbackCtxUc = Info.CallbackContext;
        State.Descriptors = std::move(Descriptors);
        gPcwRegs.emplace(Handle, std::move(State));
    }

    if (!UnicornMem::WriteGuestBytes(Uc, RegistrationOutPtr, &Handle, sizeof(Handle))) {
        std::lock_guard<std::mutex> Guard(gPcwMu);
        gPcwRegs.erase(Handle);
        return kStatusInvalidParameter;
    }
    return kStatusSuccess;
}

void h_PcwUnregister(uint64_t Registration) {
    if (!Registration) return;
    std::lock_guard<std::mutex> Guard(gPcwMu);
    auto It = gPcwRegs.find(Registration);
    if (It == gPcwRegs.end())
        return;
    for (uint64_t InstHandle : It->second.ChildInstances) {
        gPcwInstances.erase(InstHandle);
    }
    gPcwRegs.erase(It);
}

NTSTATUS h_PcwCreateInstance(
    uint64_t InstanceOutPtr,
    uint64_t Registration,
    uint64_t NamePtr,
    uint32_t Count,
    uint64_t DataPtr) {
    uc_engine* Uc = ActiveUc();
    if (!Uc || !InstanceOutPtr || !Registration || !NamePtr)
        return kStatusInvalidParameter;

    std::wstring Name;
    if (!UnicornMem::ReadGuestUnicodeString(Uc, NamePtr, Name))
        return kStatusInvalidParameter;

    std::vector<std::vector<uint8_t>> Blocks;
    if (!ReadPcwDataBlocks(Uc, Count, DataPtr, Blocks, true))
        return kStatusInvalidParameter;

    uint64_t InstHandle = 0;
    {
        std::lock_guard<std::mutex> Guard(gPcwMu);
        auto RegIt = gPcwRegs.find(Registration);
        if (RegIt == gPcwRegs.end())
            return kStatusInvalidHandle;
        InstHandle = gNextPcwInstHandle++;
        PcwInstanceState State{};
        State.ParentRegHandle = Registration;
        State.Name = std::move(Name);
        State.Blocks = std::move(Blocks);
        gPcwInstances.emplace(InstHandle, std::move(State));
        RegIt->second.ChildInstances.insert(InstHandle);
    }

    if (!UnicornMem::WriteGuestBytes(Uc, InstanceOutPtr, &InstHandle, sizeof(InstHandle))) {
        std::lock_guard<std::mutex> Guard(gPcwMu);
        gPcwInstances.erase(InstHandle);
        auto RegIt = gPcwRegs.find(Registration);
        if (RegIt != gPcwRegs.end())
            RegIt->second.ChildInstances.erase(InstHandle);
        return kStatusInvalidParameter;
    }
    return kStatusSuccess;
}

void h_PcwCloseInstance(uint64_t Instance) {
    if (!Instance) return;
    std::lock_guard<std::mutex> Guard(gPcwMu);
    auto It = gPcwInstances.find(Instance);
    if (It == gPcwInstances.end())
        return;
    uint64_t ParentHandle = It->second.ParentRegHandle;
    auto RegIt = gPcwRegs.find(ParentHandle);
    if (RegIt != gPcwRegs.end())
        RegIt->second.ChildInstances.erase(Instance);
    gPcwInstances.erase(It);
}

NTSTATUS h_PcwAddInstance(
    uint64_t Buffer,
    uint64_t NamePtr,
    uint32_t Id,
    uint32_t Count,
    uint64_t DataPtr) {
    (void)Id;
    uc_engine* Uc = ActiveUc();
    if (!Uc || !Buffer || !NamePtr)
        return kStatusInvalidParameter;

    std::wstring Name;
    if (!UnicornMem::ReadGuestUnicodeString(Uc, NamePtr, Name))
        return kStatusInvalidParameter;

    std::vector<std::vector<uint8_t>> Unused;
    if (!ReadPcwDataBlocks(Uc, Count, DataPtr, Unused, false))
        return kStatusInvalidParameter;

    return kStatusSuccess;
}

} // namespace

namespace PcwCounters {

void RegisterExports() {
    Provider::AddFuncImpl("PcwRegister", h_PcwRegister);
    Provider::AddFuncImpl("PcwUnregister", h_PcwUnregister);
    Provider::AddFuncImpl("PcwCreateInstance", h_PcwCreateInstance);
    Provider::AddFuncImpl("PcwCloseInstance", h_PcwCloseInstance);
    Provider::AddFuncImpl("PcwAddInstance", h_PcwAddInstance);
}

void ResetAll() {
    std::lock_guard<std::mutex> Guard(gPcwMu);
    gPcwRegs.clear();
    gPcwInstances.clear();
    gNextPcwRegHandle = kPcwRegHandleBase;
    gNextPcwInstHandle = kPcwInstHandleBase;
}

} // namespace PcwCounters
