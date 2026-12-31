#include "include/unaligned_io.h"
#include "flt_ecp_and_info.h"
#include "flt_internal.h"
#include "host/providers/provider.h"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint32_t kMaxEcpBytes = 0x100000u;
constexpr NTSTATUS kStatusNotFound = (NTSTATUS)0xC0000225L;
constexpr NTSTATUS kStatusNameCollision = (NTSTATUS)0xC0000035L;
constexpr NTSTATUS kStatusBufferTooSmall = (NTSTATUS)0xC0000023L;
constexpr NTSTATUS kStatusInsufficientRes = (NTSTATUS)0xC000009AL;

// Exact x64 layouts verified against Windows Kits 10.0.26100.0\shared\fltUserStructures.h
#pragma pack(push, 1)
struct GuestInstanceBasicInfo {
    uint32_t NextEntryOffset;
    uint16_t InstanceNameLength;
    uint16_t InstanceNameBufferOffset;
};
struct GuestInstancePartialInfo {
    uint32_t NextEntryOffset;
    uint16_t InstanceNameLength;
    uint16_t InstanceNameBufferOffset;
    uint16_t AltitudeLength;
    uint16_t AltitudeBufferOffset;
};
struct GuestInstanceFullInfo {
    uint32_t NextEntryOffset;
    uint16_t InstanceNameLength;
    uint16_t InstanceNameBufferOffset;
    uint16_t AltitudeLength;
    uint16_t AltitudeBufferOffset;
    uint16_t VolumeNameLength;
    uint16_t VolumeNameBufferOffset;
    uint16_t FilterNameLength;
    uint16_t FilterNameBufferOffset;
};
struct GuestInstanceAggregateStandardInfo {
    uint32_t NextEntryOffset;
    uint32_t Flags; // FLTFL_IASI_IS_MINIFILTER = 1
    uint32_t MiniFilterFlags;
    uint32_t FrameID;
    uint32_t VolumeFileSystemType; // FLT_FSTYPE_NTFS = 2
    uint16_t InstanceNameLength;
    uint16_t InstanceNameBufferOffset;
    uint16_t AltitudeLength;
    uint16_t AltitudeBufferOffset;
    uint16_t VolumeNameLength;
    uint16_t VolumeNameBufferOffset;
    uint16_t FilterNameLength;
    uint16_t FilterNameBufferOffset;
    uint32_t SupportedFeatures;
};
#pragma pack(pop)
static_assert(sizeof(GuestInstanceBasicInfo) == 0x08, "INSTANCE_BASIC_INFORMATION header must be 0x08");
static_assert(sizeof(GuestInstancePartialInfo) == 0x0C, "INSTANCE_PARTIAL_INFORMATION header must be 0x0C");
static_assert(sizeof(GuestInstanceFullInfo) == 0x14, "INSTANCE_FULL_INFORMATION header must be 0x14");
static_assert(sizeof(GuestInstanceAggregateStandardInfo) == 0x28, "INSTANCE_AGGREGATE_STANDARD_INFORMATION header must be 0x28");

struct EcpEntry {
    uint64_t ContextUc = 0;
    GUID Type{};
    uint32_t Size = 0;
    uint64_t CleanupCbUc = 0;
    uint64_t ListUc = 0;
    uint64_t LookasideUc = 0;
    bool Acknowledged = false;
    bool FromUserMode = false;
    bool FromLookaside = false;
};

struct EcpListState {
    uint64_t ListUc = 0;
    std::vector<uint64_t> Entries;
};

struct EcpLookasideState {
    uint64_t LookasideUc = 0;
    uint32_t Size = 0;
    uint32_t Tag = 0;
    uint32_t Flags = 0;
};

struct PendingEcpCleanup {
    uint64_t ContextUc = 0;
    uint64_t CleanupCbUc = 0;
    GUID Type{};
};

// Leaf mutexes: never invoke guest callbacks or allocate/free pool while held.
std::mutex gFltSdMu;
std::unordered_set<uint64_t> gFltSdSet;

std::mutex gEcpMu;
std::unordered_map<uint64_t, EcpEntry> gEcpEntries;
std::unordered_map<uint64_t, EcpListState> gEcpLists;
std::unordered_map<uint64_t, EcpLookasideState> gEcpLookasides;
std::unordered_map<uint64_t, uint64_t> gCbdEcpLists;
std::unordered_map<uint64_t, uint64_t> gIrpEcpLists;

void RegisterFltBoolExport(const char* Name, PVOID Fn) {
    FltDetail::RegisterFltExport(Name, Fn);
    std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
    Provider::hook_return_widths[Fn] = 1;
}

void RunEcpCleanups(uc_engine* Uc, const std::vector<PendingEcpCleanup>& Items) {
    if (!Uc) Uc = FltDetail::CurrentUc();
    for (const auto& Item : Items) {
        if (Item.CleanupCbUc != 0 && Uc) {
            uint64_t GuidUc = UnicornMem::AllocatePoolWithTag(Uc, sizeof(GUID), 'gPcE');
            if (GuidUc) {
                UnicornMem::WriteGuestBytes(Uc, GuidUc, &Item.Type, sizeof(GUID));
            }
            uint64_t RetRax = 0;
            UnicornEmu::InvokeGuestFunction(Item.CleanupCbUc, Item.ContextUc, GuidUc, 0, 0, 2, &RetRax, 0);
            FltDetail::SafeFreePool(Uc, GuidUc);
        }
        FltDetail::SafeFreePool(Uc, Item.ContextUc);
    }
}

bool GuidEqual(const GUID& A, const GUID& B) {
    return memcmp(&A, &B, sizeof(GUID)) == 0;
}

// ---------- Default Security Descriptor ----------

NTSTATUS h_FltBuildDefaultSecurityDescriptor(PSECURITY_DESCRIPTOR* SecurityDescriptor, ACCESS_MASK DesiredAccess) {
    if (!SecurityDescriptor) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    if (!Uc) return kStatusInsufficientRes;

    const ACCESS_MASK Mask = DesiredAccess ? DesiredAccess : (ACCESS_MASK)0x001F01FFu; // FLT_PORT_ALL_ACCESS
    static const uint8_t kSystemSid[12] = { 1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0 }; // S-1-5-18
    static const uint8_t kAdminsSid[16] = { 1, 2, 0, 0, 0, 0, 0, 5, 32, 0, 0, 0, 0x20, 0x02, 0x00, 0x00 }; // S-1-5-32-544

    // Layout: [0x14 SD header][0x34 DACL (8 hdr + 20 ACE + 24 ACE)][0x0C Owner][0x0C Group] = 0x60 bytes
    constexpr uint32_t kDaclOff = 0x14u;
    constexpr uint32_t kDaclSize = 8u + 20u + 24u;
    constexpr uint32_t kOwnerOff = kDaclOff + kDaclSize;
    constexpr uint32_t kGroupOff = kOwnerOff + sizeof(kSystemSid);
    constexpr uint32_t kTotalSize = kGroupOff + sizeof(kSystemSid);

    uint8_t SdBuf[kTotalSize] = {};
    SdBuf[0] = 1; // SECURITY_DESCRIPTOR_REVISION
    WriteLe<uint16_t>(SdBuf + 2, static_cast<uint16_t>(0x8004u)); // SE_SELF_RELATIVE | SE_DACL_PRESENT
    WriteLe<uint32_t>(SdBuf + 4, static_cast<uint32_t>(kOwnerOff));
    WriteLe<uint32_t>(SdBuf + 8, static_cast<uint32_t>(kGroupOff));
    WriteLe<uint32_t>(SdBuf + 16, static_cast<uint32_t>(kDaclOff));

    uint8_t* Dacl = SdBuf + kDaclOff;
    Dacl[0] = 2; // ACL_REVISION
    WriteLe<uint16_t>(Dacl + 2, static_cast<uint16_t>((uint16_t)kDaclSize));
    WriteLe<uint16_t>(Dacl + 4, static_cast<uint16_t>(2)); // AceCount

    // ACE 0: ACCESS_ALLOWED_ACE for S-1-5-18
    uint8_t* Ace0 = Dacl + 8;
    Ace0[0] = 0; // ACCESS_ALLOWED_ACE_TYPE
    WriteLe<uint16_t>(Ace0 + 2, static_cast<uint16_t>(20));
    WriteLe<uint32_t>(Ace0 + 4, static_cast<uint32_t>(Mask));
    memcpy(Ace0 + 8, kSystemSid, sizeof(kSystemSid));

    // ACE 1: ACCESS_ALLOWED_ACE for S-1-5-32-544
    uint8_t* Ace1 = Ace0 + 20;
    Ace1[0] = 0; // ACCESS_ALLOWED_ACE_TYPE
    WriteLe<uint16_t>(Ace1 + 2, static_cast<uint16_t>(24));
    WriteLe<uint32_t>(Ace1 + 4, static_cast<uint32_t>(Mask));
    memcpy(Ace1 + 8, kAdminsSid, sizeof(kAdminsSid));

    memcpy(SdBuf + kOwnerOff, kSystemSid, sizeof(kSystemSid));
    memcpy(SdBuf + kGroupOff, kSystemSid, sizeof(kSystemSid));

    uint64_t SdUc = UnicornMem::AllocatePoolWithTag(Uc, kTotalSize, 'dSlF');
    if (!SdUc) return kStatusInsufficientRes;
    if (!UnicornMem::WriteGuestBytes(Uc, SdUc, SdBuf, kTotalSize)) {
        FltDetail::SafeFreePool(Uc, SdUc);
        return STATUS_INVALID_PARAMETER;
    }
    {
        std::lock_guard<std::mutex> Guard(gFltSdMu);
        gFltSdSet.insert(SdUc);
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptor, &SdUc, sizeof(SdUc))) {
        {
            std::lock_guard<std::mutex> Guard(gFltSdMu);
            gFltSdSet.erase(SdUc);
        }
        FltDetail::SafeFreePool(Uc, SdUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

void h_FltFreeSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor) {
    if (!SecurityDescriptor) return;
    uint64_t SdVa = (uint64_t)SecurityDescriptor;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> Guard(gFltSdMu);
        auto It = gFltSdSet.find(SdVa);
        if (It != gFltSdSet.end()) {
            gFltSdSet.erase(It);
            Owned = true;
        }
    }
    if (Owned) {
        FltDetail::SafeFreePool(FltDetail::CurrentUc(), SdVa);
    }
}

// ---------- FltGetInstanceInformation ----------

static void AppendWide(std::vector<uint8_t>& Buf, const std::wstring& Text, uint16_t& OutLen, uint16_t& OutOff) {
    OutOff = (uint16_t)Buf.size();
    OutLen = (uint16_t)(Text.size() * sizeof(wchar_t));
    if (OutLen > 0) {
        size_t Pos = Buf.size();
        Buf.resize(Pos + OutLen);
        memcpy(Buf.data() + Pos, Text.data(), OutLen);
    }
}

NTSTATUS h_FltGetInstanceInformation(
    PVOID Instance,
    uint32_t InformationClass,
    PVOID Buffer,
    ULONG BufferSize,
    PULONG BytesReturned)
{
    if (!BytesReturned) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    ULONG Zero = 0;

    std::wstring FilterName = L"MiniFilter";
    std::wstring VolumeName = L"\\Device\\HarddiskVolume3";
    uint32_t FsType = FltDetail::kFltFsTypeNtfs;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(FltDetail::gFltStateMu);
        auto Iit = FltDetail::gFltInstances.find((uint64_t)Instance);
        if (Iit != FltDetail::gFltInstances.end()) {
            Found = true;
            auto Fit = FltDetail::gFltFilters.find(Iit->second.FilterUc);
            if (Fit != FltDetail::gFltFilters.end() && !Fit->second.FilterName.empty()) {
                FilterName = Fit->second.FilterName;
            }
            auto Vit = FltDetail::gFltVolumes.find(Iit->second.VolumeUc);
            if (Vit != FltDetail::gFltVolumes.end()) {
                if (!Vit->second.VolumeName.empty()) VolumeName = Vit->second.VolumeName;
                FsType = Vit->second.FileSystemType;
            }
        }
    }
    if (!Found) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)BytesReturned, &Zero, sizeof(Zero));
        return STATUS_INVALID_PARAMETER;
    }

    const std::wstring InstName = FilterName + L" Instance";
    const std::wstring Altitude = L"370000";
    std::vector<uint8_t> Out;

    switch (InformationClass) {
    case 0u: { // InstanceBasicInformation
        Out.resize(sizeof(GuestInstanceBasicInfo), 0);
        uint16_t InstLen = 0, InstOff = 0;
        AppendWide(Out, InstName, InstLen, InstOff);
        auto* Hdr = (GuestInstanceBasicInfo*)Out.data();
        Hdr->InstanceNameLength = InstLen;
        Hdr->InstanceNameBufferOffset = InstOff;
        break;
    }
    case 1u: { // InstancePartialInformation
        Out.resize(sizeof(GuestInstancePartialInfo), 0);
        uint16_t InstLen = 0, InstOff = 0, AltLen = 0, AltOff = 0;
        AppendWide(Out, InstName, InstLen, InstOff);
        AppendWide(Out, Altitude, AltLen, AltOff);
        auto* Hdr = (GuestInstancePartialInfo*)Out.data();
        Hdr->InstanceNameLength = InstLen;
        Hdr->InstanceNameBufferOffset = InstOff;
        Hdr->AltitudeLength = AltLen;
        Hdr->AltitudeBufferOffset = AltOff;
        break;
    }
    case 2u: { // InstanceFullInformation
        Out.resize(sizeof(GuestInstanceFullInfo), 0);
        uint16_t InstLen = 0, InstOff = 0, AltLen = 0, AltOff = 0;
        uint16_t VolLen = 0, VolOff = 0, FltLen = 0, FltOff = 0;
        AppendWide(Out, InstName, InstLen, InstOff);
        AppendWide(Out, Altitude, AltLen, AltOff);
        AppendWide(Out, VolumeName, VolLen, VolOff);
        AppendWide(Out, FilterName, FltLen, FltOff);
        auto* Hdr = (GuestInstanceFullInfo*)Out.data();
        Hdr->InstanceNameLength = InstLen;
        Hdr->InstanceNameBufferOffset = InstOff;
        Hdr->AltitudeLength = AltLen;
        Hdr->AltitudeBufferOffset = AltOff;
        Hdr->VolumeNameLength = VolLen;
        Hdr->VolumeNameBufferOffset = VolOff;
        Hdr->FilterNameLength = FltLen;
        Hdr->FilterNameBufferOffset = FltOff;
        break;
    }
    case 3u: { // InstanceAggregateStandardInformation
        Out.resize(sizeof(GuestInstanceAggregateStandardInfo), 0);
        uint16_t InstLen = 0, InstOff = 0, AltLen = 0, AltOff = 0;
        uint16_t VolLen = 0, VolOff = 0, FltLen = 0, FltOff = 0;
        AppendWide(Out, InstName, InstLen, InstOff);
        AppendWide(Out, Altitude, AltLen, AltOff);
        AppendWide(Out, VolumeName, VolLen, VolOff);
        AppendWide(Out, FilterName, FltLen, FltOff);
        auto* Hdr = (GuestInstanceAggregateStandardInfo*)Out.data();
        Hdr->Flags = 1u; // FLTFL_IASI_IS_MINIFILTER
        Hdr->VolumeFileSystemType = FsType; // FLT_FSTYPE_NTFS = 2
        Hdr->InstanceNameLength = InstLen;
        Hdr->InstanceNameBufferOffset = InstOff;
        Hdr->AltitudeLength = AltLen;
        Hdr->AltitudeBufferOffset = AltOff;
        Hdr->VolumeNameLength = VolLen;
        Hdr->VolumeNameBufferOffset = VolOff;
        Hdr->FilterNameLength = FltLen;
        Hdr->FilterNameBufferOffset = FltOff;
        break;
    }
    default:
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)BytesReturned, &Zero, sizeof(Zero));
        return STATUS_INVALID_PARAMETER;
    }

    const ULONG Needed = (ULONG)Out.size();
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)BytesReturned, &Needed, sizeof(Needed))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (BufferSize < Needed || !Buffer) {
        return kStatusBufferTooSmall;
    }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)Buffer, Out.data(), Out.size())
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- FltMgr ECP Subsystem + FsRtlSetEcpListIntoIrp ----------

NTSTATUS h_FltInitExtraCreateParameterLookasideList(
    PVOID Filter, PVOID Lookaside, ULONG Flags, SIZE_T SizeOfObject, ULONG Tag)
{
    (void)Filter;
    if (!Lookaside || SizeOfObject == 0 || SizeOfObject > kMaxEcpBytes) {
        return STATUS_INVALID_PARAMETER;
    }
    std::lock_guard<std::mutex> Guard(gEcpMu);
    gEcpLookasides[(uint64_t)Lookaside] = EcpLookasideState{
        (uint64_t)Lookaside, (uint32_t)SizeOfObject, Tag, Flags
    };
    return STATUS_SUCCESS;
}

void h_FltDeleteExtraCreateParameterLookasideList(PVOID Filter, PVOID Lookaside, ULONG Flags) {
    (void)Filter; (void)Flags;
    if (!Lookaside) return;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    gEcpLookasides.erase((uint64_t)Lookaside);
}

static NTSTATUS AllocateEcpCommon(
    LPCGUID EcpType, ULONG SizeOfContext, ULONG Flags, PVOID CleanupCb, ULONG PoolTag,
    bool FromLookaside, uint64_t LookasideUc, PVOID* EcpContext)
{
    (void)Flags;
    if (!EcpType || !EcpContext || SizeOfContext == 0 || SizeOfContext > kMaxEcpBytes) {
        return STATUS_INVALID_PARAMETER;
    }
    auto* Uc = FltDetail::CurrentUc();
    if (!Uc) return kStatusInsufficientRes;

    GUID TypeGuid{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)EcpType, &TypeGuid, sizeof(TypeGuid))) {
        return STATUS_INVALID_PARAMETER;
    }

    ULONG AllocSize = SizeOfContext;
    if (FromLookaside) {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        auto It = gEcpLookasides.find(LookasideUc);
        if (It == gEcpLookasides.end()) return STATUS_INVALID_PARAMETER;
        if (It->second.Size > AllocSize) AllocSize = It->second.Size;
        if (!PoolTag) PoolTag = It->second.Tag;
    }

    uint64_t CtxUc = UnicornMem::AllocatePoolWithTag(Uc, AllocSize, PoolTag ? PoolTag : 'cPcE');
    if (!CtxUc) return kStatusInsufficientRes;
    std::vector<uint8_t> Zeros(AllocSize, 0);
    if (!UnicornMem::WriteGuestBytes(Uc, CtxUc, Zeros.data(), Zeros.size())) {
        FltDetail::SafeFreePool(Uc, CtxUc);
        return STATUS_INVALID_PARAMETER;
    }

    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        gEcpEntries[CtxUc] = EcpEntry{
            CtxUc, TypeGuid, SizeOfContext, (uint64_t)CleanupCb, 0, LookasideUc, false, false, FromLookaside
        };
    }

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)EcpContext, &CtxUc, sizeof(CtxUc))) {
        {
            std::lock_guard<std::mutex> Guard(gEcpMu);
            gEcpEntries.erase(CtxUc);
        }
        FltDetail::SafeFreePool(Uc, CtxUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_FltAllocateExtraCreateParameterFromLookasideList(
    PVOID Filter, LPCGUID EcpType, ULONG SizeOfContext, ULONG Flags,
    PVOID EcpCleanupCallback, PVOID Lookaside, PVOID* EcpContext)
{
    (void)Filter;
    if (!Lookaside) return STATUS_INVALID_PARAMETER;
    return AllocateEcpCommon(EcpType, SizeOfContext, Flags, EcpCleanupCallback, 0, true, (uint64_t)Lookaside, EcpContext);
}

NTSTATUS h_FltAllocateExtraCreateParameter(
    PVOID Filter, LPCGUID EcpType, ULONG SizeOfContext, ULONG Flags,
    PVOID EcpCleanupCallback, ULONG PoolTag, PVOID* EcpContext)
{
    (void)Filter;
    return AllocateEcpCommon(EcpType, SizeOfContext, Flags, EcpCleanupCallback, PoolTag, false, 0, EcpContext);
}

void h_FltFreeExtraCreateParameter(PVOID Filter, PVOID EcpContext) {
    (void)Filter;
    if (!EcpContext) return;
    uint64_t CtxUc = (uint64_t)EcpContext;
    std::vector<PendingEcpCleanup> Cleanups;
    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        auto It = gEcpEntries.find(CtxUc);
        if (It == gEcpEntries.end()) return;
        if (It->second.ListUc != 0) {
            auto Lit = gEcpLists.find(It->second.ListUc);
            if (Lit != gEcpLists.end()) {
                auto& Vec = Lit->second.Entries;
                Vec.erase(std::remove(Vec.begin(), Vec.end(), CtxUc), Vec.end());
            }
        }
        Cleanups.push_back(PendingEcpCleanup{ It->second.ContextUc, It->second.CleanupCbUc, It->second.Type });
        gEcpEntries.erase(It);
    }
    RunEcpCleanups(FltDetail::CurrentUc(), Cleanups);
}

NTSTATUS h_FltAllocateExtraCreateParameterList(PVOID Filter, ULONG Flags, PVOID* EcpList) {
    (void)Filter; (void)Flags;
    if (!EcpList) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    if (!Uc) return kStatusInsufficientRes;

    uint64_t ListUc = UnicornMem::AllocatePoolWithTag(Uc, 0x18u, 'lPcE');
    if (!ListUc) return kStatusInsufficientRes;
    uint8_t Zeros[0x18] = {};
    UnicornMem::WriteGuestBytes(Uc, ListUc, Zeros, sizeof(Zeros));

    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        gEcpLists[ListUc] = EcpListState{ ListUc, {} };
    }
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)EcpList, &ListUc, sizeof(ListUc))) {
        {
            std::lock_guard<std::mutex> Guard(gEcpMu);
            gEcpLists.erase(ListUc);
        }
        FltDetail::SafeFreePool(Uc, ListUc);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

void h_FltFreeExtraCreateParameterList(PVOID Filter, PVOID EcpList) {
    (void)Filter;
    if (!EcpList) return;
    uint64_t ListUc = (uint64_t)EcpList;
    std::vector<PendingEcpCleanup> Cleanups;
    bool FoundList = false;
    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        auto Lit = gEcpLists.find(ListUc);
        if (Lit == gEcpLists.end()) return;
        FoundList = true;
        for (uint64_t CtxUc : Lit->second.Entries) {
            auto Eit = gEcpEntries.find(CtxUc);
            if (Eit != gEcpEntries.end()) {
                Cleanups.push_back(PendingEcpCleanup{ Eit->second.ContextUc, Eit->second.CleanupCbUc, Eit->second.Type });
                gEcpEntries.erase(Eit);
            }
        }
        gEcpLists.erase(Lit);
        for (auto It = gCbdEcpLists.begin(); It != gCbdEcpLists.end(); ) {
            if (It->second == ListUc) It = gCbdEcpLists.erase(It);
            else ++It;
        }
        for (auto It = gIrpEcpLists.begin(); It != gIrpEcpLists.end(); ) {
            if (It->second == ListUc) It = gIrpEcpLists.erase(It);
            else ++It;
        }
    }
    auto* Uc = FltDetail::CurrentUc();
    RunEcpCleanups(Uc, Cleanups);
    if (FoundList) {
        FltDetail::SafeFreePool(Uc, ListUc);
    }
}

NTSTATUS h_FltInsertExtraCreateParameter(PVOID Filter, PVOID EcpList, PVOID EcpContext) {
    (void)Filter;
    if (!EcpList || !EcpContext) return STATUS_INVALID_PARAMETER;
    uint64_t ListUc = (uint64_t)EcpList;
    uint64_t CtxUc = (uint64_t)EcpContext;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    auto Lit = gEcpLists.find(ListUc);
    auto Eit = gEcpEntries.find(CtxUc);
    if (Lit == gEcpLists.end() || Eit == gEcpEntries.end()) return STATUS_INVALID_PARAMETER;
    if (Eit->second.ListUc != 0) return STATUS_INVALID_PARAMETER;
    for (uint64_t ExistingUc : Lit->second.Entries) {
        auto Xit = gEcpEntries.find(ExistingUc);
        if (Xit != gEcpEntries.end() && GuidEqual(Xit->second.Type, Eit->second.Type)) {
            return kStatusNameCollision;
        }
    }
    Lit->second.Entries.push_back(CtxUc);
    Eit->second.ListUc = ListUc;
    return STATUS_SUCCESS;
}

static NTSTATUS LookupOrRemoveEcp(PVOID EcpList, LPCGUID EcpType, PVOID* EcpContext, PULONG EcpContextSize, bool Remove) {
    if (!EcpList || !EcpType) return STATUS_INVALID_PARAMETER;
    auto* Uc = FltDetail::CurrentUc();
    GUID Target{};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)EcpType, &Target, sizeof(Target))) {
        return STATUS_INVALID_PARAMETER;
    }

    uint64_t FoundCtx = 0;
    ULONG FoundSize = 0;
    bool Found = false;
    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        auto Lit = gEcpLists.find((uint64_t)EcpList);
        if (Lit == gEcpLists.end()) return STATUS_INVALID_PARAMETER;
        auto& Vec = Lit->second.Entries;
        for (size_t I = 0; I < Vec.size(); ++I) {
            auto Eit = gEcpEntries.find(Vec[I]);
            if (Eit != gEcpEntries.end() && GuidEqual(Eit->second.Type, Target)) {
                Found = true;
                FoundCtx = Eit->second.ContextUc;
                FoundSize = Eit->second.Size;
                if (Remove) {
                    Eit->second.ListUc = 0;
                    Vec.erase(Vec.begin() + (ptrdiff_t)I);
                }
                break;
            }
        }
    }
    if (EcpContext) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)EcpContext, &FoundCtx, sizeof(FoundCtx));
    }
    if (EcpContextSize) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)EcpContextSize, &FoundSize, sizeof(FoundSize));
    }
    return Found ? STATUS_SUCCESS : kStatusNotFound;
}

NTSTATUS h_FltFindExtraCreateParameter(PVOID Filter, PVOID EcpList, LPCGUID EcpType, PVOID* EcpContext, PULONG EcpContextSize) {
    (void)Filter;
    return LookupOrRemoveEcp(EcpList, EcpType, EcpContext, EcpContextSize, false);
}

NTSTATUS h_FltRemoveExtraCreateParameter(PVOID Filter, PVOID EcpList, LPCGUID EcpType, PVOID* EcpContext, PULONG EcpContextSize) {
    (void)Filter;
    return LookupOrRemoveEcp(EcpList, EcpType, EcpContext, EcpContextSize, true);
}

void h_FltAcknowledgeEcp(PVOID Filter, PVOID EcpContext) {
    (void)Filter;
    if (!EcpContext) return;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    auto It = gEcpEntries.find((uint64_t)EcpContext);
    if (It != gEcpEntries.end()) It->second.Acknowledged = true;
}

BOOLEAN h_FltIsEcpAcknowledged(PVOID Filter, PVOID EcpContext) {
    (void)Filter;
    if (!EcpContext) return FALSE;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    auto It = gEcpEntries.find((uint64_t)EcpContext);
    return (It != gEcpEntries.end() && It->second.Acknowledged) ? TRUE : FALSE;
}

BOOLEAN h_FltIsEcpFromUserMode(PVOID Filter, PVOID EcpContext) {
    (void)Filter;
    if (!EcpContext) return FALSE;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    auto It = gEcpEntries.find((uint64_t)EcpContext);
    return (It != gEcpEntries.end() && It->second.FromUserMode) ? TRUE : FALSE;
}

void h_FltPrepareToReuseEcp(PVOID Filter, PVOID EcpContext) {
    (void)Filter;
    if (!EcpContext) return;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    auto It = gEcpEntries.find((uint64_t)EcpContext);
    if (It != gEcpEntries.end() && It->second.ListUc == 0) {
        It->second.Acknowledged = false;
        It->second.FromUserMode = false;
    }
}

NTSTATUS h_FltGetEcpListFromCallbackData(PVOID Filter, PVOID CallbackData, PVOID* EcpList) {
    (void)Filter;
    if (!CallbackData || !EcpList) return STATUS_INVALID_PARAMETER;
    uint64_t ListUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        auto It = gCbdEcpLists.find((uint64_t)CallbackData);
        if (It != gCbdEcpLists.end()) {
            ListUc = It->second;
        } else {
            auto Iit = gIrpEcpLists.find((uint64_t)CallbackData);
            if (Iit != gIrpEcpLists.end()) ListUc = Iit->second;
        }
    }
    return UnicornMem::WriteGuestBytes(FltDetail::CurrentUc(), (uint64_t)EcpList, &ListUc, sizeof(ListUc))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_FltSetEcpListIntoCallbackData(PVOID Filter, PVOID CallbackData, PVOID EcpList) {
    (void)Filter;
    if (!CallbackData) return STATUS_INVALID_PARAMETER;
    FltEcpInfo::SetCallbackDataEcpList((uint64_t)CallbackData, (uint64_t)EcpList);
    return STATUS_SUCCESS;
}

NTSTATUS h_FsRtlSetEcpListIntoIrp(PVOID Irp, PVOID EcpList) {
    if (!Irp || !EcpList) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    gIrpEcpLists[(uint64_t)Irp] = (uint64_t)EcpList;
    return STATUS_SUCCESS;
}

NTSTATUS h_FsRtlGetEcpListFromIrp(PVOID Irp, PVOID* EcpList) {
    if (!Irp || !EcpList) return STATUS_INVALID_PARAMETER;
    uint64_t ListUc = 0;
    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        auto It = gIrpEcpLists.find((uint64_t)Irp);
        if (It != gIrpEcpLists.end()) ListUc = It->second;
    }
    return UnicornMem::WriteGuestBytes(FltDetail::CurrentUc(), (uint64_t)EcpList, &ListUc, sizeof(ListUc))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

} // namespace

namespace FltEcpInfo {

void SetCallbackDataEcpList(uint64_t CbdUc, uint64_t EcpListUc) {
    if (!CbdUc) return;
    std::lock_guard<std::mutex> Guard(gEcpMu);
    if (EcpListUc) {
        gCbdEcpLists[CbdUc] = EcpListUc;
    } else {
        gCbdEcpLists.erase(CbdUc);
    }
}

void RegisterExports() {
    FltDetail::RegisterFltExport("FltBuildDefaultSecurityDescriptor", (PVOID)h_FltBuildDefaultSecurityDescriptor);
    FltDetail::RegisterFltExport("FltFreeSecurityDescriptor", (PVOID)h_FltFreeSecurityDescriptor);
    FltDetail::RegisterFltExport("FltGetInstanceInformation", (PVOID)h_FltGetInstanceInformation);
    FltDetail::RegisterFltExport("FltInitExtraCreateParameterLookasideList", (PVOID)h_FltInitExtraCreateParameterLookasideList);
    FltDetail::RegisterFltExport("FltDeleteExtraCreateParameterLookasideList", (PVOID)h_FltDeleteExtraCreateParameterLookasideList);
    FltDetail::RegisterFltExport("FltAllocateExtraCreateParameterFromLookasideList", (PVOID)h_FltAllocateExtraCreateParameterFromLookasideList);
    FltDetail::RegisterFltExport("FltAllocateExtraCreateParameter", (PVOID)h_FltAllocateExtraCreateParameter);
    FltDetail::RegisterFltExport("FltFreeExtraCreateParameter", (PVOID)h_FltFreeExtraCreateParameter);
    FltDetail::RegisterFltExport("FltAllocateExtraCreateParameterList", (PVOID)h_FltAllocateExtraCreateParameterList);
    FltDetail::RegisterFltExport("FltFreeExtraCreateParameterList", (PVOID)h_FltFreeExtraCreateParameterList);
    FltDetail::RegisterFltExport("FltInsertExtraCreateParameter", (PVOID)h_FltInsertExtraCreateParameter);
    FltDetail::RegisterFltExport("FltFindExtraCreateParameter", (PVOID)h_FltFindExtraCreateParameter);
    FltDetail::RegisterFltExport("FltRemoveExtraCreateParameter", (PVOID)h_FltRemoveExtraCreateParameter);
    FltDetail::RegisterFltExport("FltAcknowledgeEcp", (PVOID)h_FltAcknowledgeEcp);
    RegisterFltBoolExport("FltIsEcpAcknowledged", (PVOID)h_FltIsEcpAcknowledged);
    RegisterFltBoolExport("FltIsEcpFromUserMode", (PVOID)h_FltIsEcpFromUserMode);
    FltDetail::RegisterFltExport("FltPrepareToReuseEcp", (PVOID)h_FltPrepareToReuseEcp);
    FltDetail::RegisterFltExport("FltGetEcpListFromCallbackData", (PVOID)h_FltGetEcpListFromCallbackData);
    FltDetail::RegisterFltExport("FltSetEcpListIntoCallbackData", (PVOID)h_FltSetEcpListIntoCallbackData);
    Provider::AddFuncImpl("FsRtlSetEcpListIntoIrp", h_FsRtlSetEcpListIntoIrp);
    Provider::AddFuncImpl("FsRtlGetEcpListFromIrp", h_FsRtlGetEcpListFromIrp);
}

void ResetAll() {
    { std::lock_guard<std::mutex> Guard(gFltSdMu); gFltSdSet.clear(); }
    {
        std::lock_guard<std::mutex> Guard(gEcpMu);
        gEcpEntries.clear();
        gEcpLists.clear();
        gEcpLookasides.clear();
        gCbdEcpLists.clear();
        gIrpEcpLists.clear();
    }
}

} // namespace FltEcpInfo
