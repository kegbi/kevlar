#include "include/common.h"
#include "api/ps/se_security_ops.h"
#include "api/ps/se_sddl.h"
#include "api/ps/ps_process.h"
#include "api/nt/nt_memory.h"
#include "api/ob/ob_object.h"
#include <algorithm>
#include <cstring>
#include <mutex>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

constexpr uint64_t kTokenHandleBase = 0x5E700001ULL;
constexpr uint64_t kKernelHandleBit = 0x8000000000000000ULL;
constexpr ULONG kObjKernelHandle    = 0x00000200u;

constexpr uint16_t kSeOwnerDefaulted = 0x0001u;
constexpr uint16_t kSeGroupDefaulted = 0x0002u;
constexpr uint16_t kSeDaclPresent    = 0x0004u;
constexpr uint16_t kSeDaclDefaulted  = 0x0008u;
constexpr uint16_t kSeSaclPresent    = 0x0010u;
constexpr uint16_t kSeSaclDefaulted  = 0x0020u;
constexpr uint16_t kSeDaclProtected  = 0x1000u;
constexpr uint16_t kSeSaclProtected  = 0x2000u;
constexpr uint16_t kSeSelfRelative   = 0x8000u;

constexpr ULONG kSecInfoOwner           = 0x00000001u;
constexpr ULONG kSecInfoGroup           = 0x00000002u;
constexpr ULONG kSecInfoDacl            = 0x00000004u;
constexpr ULONG kSecInfoSacl            = 0x00000008u;
constexpr ULONG kSecInfoLabel           = 0x00000010u;
constexpr ULONG kSecInfoUnprotSacl      = 0x10000000u;
constexpr ULONG kSecInfoUnprotDacl      = 0x20000000u;
constexpr ULONG kSecInfoProtSacl        = 0x40000000u;
constexpr ULONG kSecInfoProtDacl        = 0x80000000u;

constexpr UCHAR kAceTypeMandatoryLabel  = 0x11u;
constexpr ULONG kMandatoryPolicyMask    = 0x00000007u;
constexpr ULONG kMandatoryAceFlagsMask  = 0x0000001Fu;

constexpr size_t kMaxLogonTermRoutines  = 64u;

struct LogonTermEntry {
    uint64_t Routine = 0;
    uint64_t Context = 0;
    bool IsEx = false;
};

// Leaf locks: never held across InvokeGuestFunction, Allocate*, FreePool, or external subsystem calls.
std::mutex gTokenHandleMu;
uint64_t gNextTokenHandle = kTokenHandleBase;
std::unordered_map<uint64_t, uint64_t> gTokenHandleMap;

std::mutex gLogonTermMu;
std::vector<LogonTermEntry> gLogonTermRoutines;

uc_engine* GetActiveEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool ReadGuestSid(uc_engine* Uc, uint64_t SidVa, std::vector<uint8_t>& OutSid) {
    OutSid.clear();
    if (!SidVa) return false;
    uint8_t Hdr[8] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, SidVa, Hdr, sizeof(Hdr))) return false;
    if (Hdr[0] != SID_REVISION || Hdr[1] > SID_MAX_SUB_AUTHORITIES) return false;
    const uint32_t Len = 8u + 4u * (uint32_t)Hdr[1];
    OutSid.resize(Len);
    return UnicornMem::ReadGuestBytes(Uc, SidVa, OutSid.data(), Len);
}

bool ReadGuestAcl(uc_engine* Uc, uint64_t AclVa, std::vector<uint8_t>& OutAcl) {
    OutAcl.clear();
    if (!AclVa) return false;
    ACL Hdr = {};
    if (!UnicornMem::ReadGuestBytes(Uc, AclVa, &Hdr, sizeof(Hdr))) return false;
    if (Hdr.AclRevision < 2 || Hdr.AclRevision > 4 || Hdr.AclSize < sizeof(ACL)) return false;
    OutAcl.resize(Hdr.AclSize);
    return UnicornMem::ReadGuestBytes(Uc, AclVa, OutAcl.data(), Hdr.AclSize);
}

bool WalkAclToOffset(const uint8_t* AclBytes, uint32_t AclSize, uint32_t TargetIndex,
    bool StopAtEnd, uint32_t& OutOffset) {
    OutOffset = 0;
    if (!AclBytes || AclSize < sizeof(ACL)) return false;
    const auto* Hdr = (const ACL*)AclBytes;
    if (Hdr->AclRevision < 2 || Hdr->AclRevision > 4 || Hdr->AclSize < sizeof(ACL) || Hdr->AclSize > AclSize) {
        return false;
    }
    const uint32_t Limit = StopAtEnd ? Hdr->AceCount : TargetIndex;
    if (!StopAtEnd && TargetIndex >= Hdr->AceCount) return false;

    uint32_t Off = sizeof(ACL);
    for (uint32_t I = 0; I < Limit; ++I) {
        if (Off + sizeof(ACE_HEADER) > Hdr->AclSize) return false;
        const auto* AceHdr = (const ACE_HEADER*)(AclBytes + Off);
        if (AceHdr->AceSize < sizeof(ACE_HEADER) || (uint32_t)Off + AceHdr->AceSize > Hdr->AclSize) {
            return false;
        }
        Off += AceHdr->AceSize;
    }
    if (!StopAtEnd) {
        if (Off + sizeof(ACE_HEADER) > Hdr->AclSize) return false;
        const auto* AceHdr = (const ACE_HEADER*)(AclBytes + Off);
        if (AceHdr->AceSize < sizeof(ACE_HEADER) || (uint32_t)Off + AceHdr->AceSize > Hdr->AclSize) {
            return false;
        }
    }
    OutOffset = Off;
    return true;
}

bool IsMandatoryLabelSid(const std::vector<uint8_t>& Sid) {
    if (Sid.size() < 12u) return false;
    if (Sid[0] != SID_REVISION || Sid[1] < 1u || Sid[1] > SID_MAX_SUB_AUTHORITIES) return false;
    return Sid[2] == 0 && Sid[3] == 0 && Sid[4] == 0 &&
           Sid[5] == 0 && Sid[6] == 0 && Sid[7] == 16u; // SECURITY_MANDATORY_LABEL_AUTHORITY (S-1-16-*)
}

void WriteSingleSubAuthSid(uint8_t* Dst, uint8_t AuthLastByte, uint32_t SubAuth0) {
    Dst[0] = SID_REVISION;
    Dst[1] = 1u;
    Dst[2] = 0; Dst[3] = 0; Dst[4] = 0; Dst[5] = 0; Dst[6] = 0; Dst[7] = AuthLastByte;
    std::memcpy(Dst + 8, &SubAuth0, sizeof(SubAuth0));
}

struct SdParts {
    uint16_t Control = 0;
    bool HasOwner = false;
    bool HasGroup = false;
    bool HasDacl = false;
    bool HasSacl = false;
    std::vector<uint8_t> Owner;
    std::vector<uint8_t> Group;
    std::vector<uint8_t> Dacl;
    std::vector<uint8_t> Sacl;
};

bool ExtractSdParts(uc_engine* Uc, uint64_t SdVa, SdParts& Out) {
    Out = {};
    if (!SdVa) return true;
    uint8_t Hdr[20] = {};
    if (!UnicornMem::ReadGuestBytes(Uc, SdVa, Hdr, sizeof(Hdr))) return false;
    if (Hdr[0] != SECURITY_DESCRIPTOR_REVISION) return false;
    uint16_t Ctrl = 0;
    std::memcpy(&Ctrl, Hdr + 2, sizeof(Ctrl));
    Out.Control = (uint16_t)(Ctrl & ~kSeSelfRelative);

    if (Ctrl & kSeSelfRelative) {
        uint32_t OwnerOff = 0, GroupOff = 0, SaclOff = 0, DaclOff = 0;
        std::memcpy(&OwnerOff, Hdr + 4, 4);
        std::memcpy(&GroupOff, Hdr + 8, 4);
        std::memcpy(&SaclOff,  Hdr + 12, 4);
        std::memcpy(&DaclOff,  Hdr + 16, 4);
        if (OwnerOff) {
            if (OwnerOff < 20u || SdVa > UINT64_MAX - OwnerOff || !ReadGuestSid(Uc, SdVa + OwnerOff, Out.Owner)) return false;
            Out.HasOwner = true;
        }
        if (GroupOff) {
            if (GroupOff < 20u || SdVa > UINT64_MAX - GroupOff || !ReadGuestSid(Uc, SdVa + GroupOff, Out.Group)) return false;
            Out.HasGroup = true;
        }
        if (Ctrl & kSeSaclPresent) {
            Out.HasSacl = true;
            if (SaclOff) {
                if (SaclOff < 20u || SdVa > UINT64_MAX - SaclOff || !ReadGuestAcl(Uc, SdVa + SaclOff, Out.Sacl)) return false;
            }
        }
        if (Ctrl & kSeDaclPresent) {
            Out.HasDacl = true;
            if (DaclOff) {
                if (DaclOff < 20u || SdVa > UINT64_MAX - DaclOff || !ReadGuestAcl(Uc, SdVa + DaclOff, Out.Dacl)) return false;
            }
        }
        return true;
    }

    SECURITY_DESCRIPTOR Abs = {};
    if (!UnicornMem::ReadGuestBytes(Uc, SdVa, &Abs, sizeof(Abs))) return false;
    if (Abs.Owner) {
        if (!ReadGuestSid(Uc, (uint64_t)Abs.Owner, Out.Owner)) return false;
        Out.HasOwner = true;
    }
    if (Abs.Group) {
        if (!ReadGuestSid(Uc, (uint64_t)Abs.Group, Out.Group)) return false;
        Out.HasGroup = true;
    }
    if (Ctrl & kSeSaclPresent) {
        Out.HasSacl = true;
        if (Abs.Sacl && !ReadGuestAcl(Uc, (uint64_t)Abs.Sacl, Out.Sacl)) return false;
    }
    if (Ctrl & kSeDaclPresent) {
        Out.HasDacl = true;
        if (Abs.Dacl && !ReadGuestAcl(Uc, (uint64_t)Abs.Dacl, Out.Dacl)) return false;
    }
    return true;
}

bool IsValidThreadHandle(HANDLE ThreadHandle) {
    if (!ThreadHandle) return false;
    if (ThreadHandle == (HANDLE)-2) return true;
    if (ThreadHandle == (HANDLE)-1 || ThreadHandle == (HANDLE)4) return false;
    uint64_t ThrUc = 0, Tid = 0;
    if (LookupSyntheticThreadByHandle(ThreadHandle, ThrUc, Tid)) return true;
    if (ThreadHandle == (HANDLE)0x8 ||
        ThreadHandle == (HANDLE)0x110 ||
        ThreadHandle == (HANDLE)0x8000000000000110ULL) {
        return true;
    }
    const uintptr_t RawKey = (uintptr_t)ThreadHandle;
    const uintptr_t UnmaskedKey = RawKey & ~(uintptr_t)kKernelHandleBit;
    std::lock_guard<std::mutex> Guard(Environment::ThreadManager::ThreadManagerLock);
    return Environment::ThreadManager::environment_threads.count(RawKey) != 0 ||
           Environment::ThreadManager::environment_threads.count(UnmaskedKey) != 0;
}

// ---------------------------------------------------------------------------
// 1. RtlAddMandatoryAce
// ---------------------------------------------------------------------------
// Windows x64 ABI (verified against ntoskrnl/null.sys and ntdll):
// (Acl, AceRevision, AceFlags, LabelSid, AceType, MandatoryPolicy)
NTSTATUS h_RtlAddMandatoryAce(
    PACL Acl,
    ULONG AceRevision,
    ULONG AceFlags,
    PSID LabelSid,
    UCHAR AceType,
    ULONG MandatoryPolicy)
{
    uc_engine* Uc = GetActiveEngine();
    if (!Acl || !LabelSid) return STATUS_INVALID_PARAMETER;
    if (AceRevision != 2u && AceRevision != 4u) return (NTSTATUS)0xC0000059L; // STATUS_REVISION_MISMATCH
    if (AceType != kAceTypeMandatoryLabel) return STATUS_INVALID_PARAMETER;
    if ((MandatoryPolicy & ~kMandatoryPolicyMask) != 0u) return STATUS_INVALID_PARAMETER;
    if ((AceFlags & ~kMandatoryAceFlagsMask) != 0u) return STATUS_INVALID_PARAMETER;

    std::vector<uint8_t> SidBytes;
    if (!ReadGuestSid(Uc, (uint64_t)LabelSid, SidBytes) || !IsMandatoryLabelSid(SidBytes)) {
        return STATUS_INVALID_SID;
    }

    std::vector<uint8_t> AclBytes;
    if (!ReadGuestAcl(Uc, (uint64_t)Acl, AclBytes)) {
        return STATUS_INVALID_ACL;
    }

    uint32_t EndOff = 0;
    if (!WalkAclToOffset(AclBytes.data(), (uint32_t)AclBytes.size(), 0, true, EndOff)) {
        return STATUS_INVALID_ACL;
    }

    const uint32_t AceSize = SeSddl::Align4((uint32_t)(sizeof(ACE_HEADER) + sizeof(ACCESS_MASK) + SidBytes.size()));
    auto* Hdr = (ACL*)AclBytes.data();
    if (Hdr->AceCount == 0xFFFFu || AceSize > 0xFFFFu || EndOff + AceSize > Hdr->AclSize) {
        return STATUS_ALLOTTED_SPACE_EXCEEDED;
    }

    std::vector<uint8_t> AceBuf(AceSize, 0);
    AceBuf[0] = AceType;
    AceBuf[1] = (uint8_t)AceFlags;
    const uint16_t AceSize16 = (uint16_t)AceSize;
    std::memcpy(AceBuf.data() + 2, &AceSize16, sizeof(AceSize16));
    std::memcpy(AceBuf.data() + 4, &MandatoryPolicy, sizeof(MandatoryPolicy));
    std::memcpy(AceBuf.data() + 8, SidBytes.data(), SidBytes.size());

    std::memcpy(AclBytes.data() + EndOff, AceBuf.data(), AceBuf.size());
    Hdr->AceCount = (WORD)(Hdr->AceCount + 1u);
    if (AceRevision > Hdr->AclRevision) {
        Hdr->AclRevision = (BYTE)AceRevision;
    }

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)Acl, AclBytes.data(), AclBytes.size())) {
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

// ---------------------------------------------------------------------------
// 2. RtlQueryInformationAcl
// ---------------------------------------------------------------------------
NTSTATUS h_RtlQueryInformationAcl(
    PACL Acl,
    PVOID AclInformation,
    ULONG AclInformationLength,
    ULONG AclInformationClass)
{
    uc_engine* Uc = GetActiveEngine();
    if (!Acl || !AclInformation) return STATUS_INVALID_PARAMETER;

    std::vector<uint8_t> AclBytes;
    if (!ReadGuestAcl(Uc, (uint64_t)Acl, AclBytes)) {
        return STATUS_INVALID_ACL;
    }
    const auto* Hdr = (const ACL*)AclBytes.data();

    if (AclInformationClass == 1u) { // AclRevisionInformation
        if (AclInformationLength < 4u) return STATUS_BUFFER_TOO_SMALL;
        const ULONG Rev = Hdr->AclRevision;
        return UnicornMem::WriteGuestBytes(Uc, (uint64_t)AclInformation, &Rev, sizeof(Rev))
            ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    if (AclInformationClass == 2u) { // AclSizeInformation
        if (AclInformationLength < 12u) return STATUS_BUFFER_TOO_SMALL;
        uint32_t UsedBytes = 0;
        if (!WalkAclToOffset(AclBytes.data(), (uint32_t)AclBytes.size(), 0, true, UsedBytes)) {
            return STATUS_INVALID_ACL;
        }
        struct SizeInfo { ULONG AceCount; ULONG AclBytesInUse; ULONG AclBytesFree; };
        SizeInfo Info = {};
        Info.AceCount = Hdr->AceCount;
        Info.AclBytesInUse = UsedBytes;
        Info.AclBytesFree = (UsedBytes <= Hdr->AclSize) ? (Hdr->AclSize - UsedBytes) : 0u;
        return UnicornMem::WriteGuestBytes(Uc, (uint64_t)AclInformation, &Info, sizeof(Info))
            ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    return STATUS_INVALID_INFO_CLASS;
}

// ---------------------------------------------------------------------------
// 3. RtlGetAce
// ---------------------------------------------------------------------------
NTSTATUS h_RtlGetAce(PACL Acl, ULONG AceIndex, PVOID* Ace) {
    uc_engine* Uc = GetActiveEngine();
    if (!Acl || !Ace) return STATUS_INVALID_PARAMETER;

    std::vector<uint8_t> AclBytes;
    if (!ReadGuestAcl(Uc, (uint64_t)Acl, AclBytes)) {
        return STATUS_INVALID_PARAMETER;
    }
    uint32_t Off = 0;
    if (!WalkAclToOffset(AclBytes.data(), (uint32_t)AclBytes.size(), AceIndex, false, Off)) {
        return STATUS_INVALID_PARAMETER;
    }
    const uint64_t AceVa = (uint64_t)Acl + Off;
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)Ace, &AceVa, sizeof(AceVa))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------------------------------------------------------------------------
// 4. RtlMapGenericMask
// ---------------------------------------------------------------------------
void h_RtlMapGenericMask(PACCESS_MASK AccessMask, PGENERIC_MAPPING GenericMapping) {
    uc_engine* Uc = GetActiveEngine();
    if (!AccessMask || !GenericMapping) return;
    ACCESS_MASK Mask = 0;
    GENERIC_MAPPING Map = {};
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)AccessMask, &Mask, sizeof(Mask)) ||
        !UnicornMem::ReadGuestBytes(Uc, (uint64_t)GenericMapping, &Map, sizeof(Map))) {
        return;
    }
    if (Mask & GENERIC_READ)    Mask |= Map.GenericRead;
    if (Mask & GENERIC_WRITE)   Mask |= Map.GenericWrite;
    if (Mask & GENERIC_EXECUTE) Mask |= Map.GenericExecute;
    if (Mask & GENERIC_ALL)     Mask |= Map.GenericAll;
    Mask &= ~0xF0000000u;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)AccessMask, &Mask, sizeof(Mask));
}

// ---------------------------------------------------------------------------
// 5. SeSetSecurityDescriptorInfo (SecurityInformation is a POINTER!)
// ---------------------------------------------------------------------------
NTSTATUS h_SeSetSecurityDescriptorInfo(
    PVOID Object,
    PSECURITY_INFORMATION SecurityInformation,
    PSECURITY_DESCRIPTOR ModificationDescriptor,
    PSECURITY_DESCRIPTOR* ObjectsSecurityDescriptor,
    ULONG PoolType,
    PGENERIC_MAPPING GenericMapping)
{
    (void)Object; (void)PoolType; (void)GenericMapping;
    uc_engine* Uc = GetActiveEngine();
    if (!SecurityInformation || !ObjectsSecurityDescriptor) return STATUS_INVALID_PARAMETER;

    ULONG SecInfo = 0;
    uint64_t OldSdVa = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)SecurityInformation, &SecInfo, sizeof(SecInfo)) ||
        !UnicornMem::ReadGuestBytes(Uc, (uint64_t)ObjectsSecurityDescriptor, &OldSdVa, sizeof(OldSdVa))) {
        return STATUS_INVALID_PARAMETER;
    }

    constexpr ULONG kValueReplacingFlags =
        kSecInfoOwner | kSecInfoGroup | kSecInfoDacl | kSecInfoSacl | kSecInfoLabel;
    if ((SecInfo & kValueReplacingFlags) != 0u && !ModificationDescriptor) {
        return STATUS_INVALID_PARAMETER;
    }

    SdParts Merged = {};
    if (OldSdVa && !ExtractSdParts(Uc, OldSdVa, Merged)) {
        return STATUS_INVALID_SECURITY_DESCR;
    }
    SdParts Mod = {};
    if (ModificationDescriptor && !ExtractSdParts(Uc, (uint64_t)ModificationDescriptor, Mod)) {
        return STATUS_INVALID_SECURITY_DESCR;
    }

    if (SecInfo & kSecInfoOwner) {
        Merged.Owner = Mod.Owner;
        Merged.HasOwner = Mod.HasOwner;
        Merged.Control = (uint16_t)((Merged.Control & ~kSeOwnerDefaulted) | (Mod.Control & kSeOwnerDefaulted));
    }
    if (SecInfo & kSecInfoGroup) {
        Merged.Group = Mod.Group;
        Merged.HasGroup = Mod.HasGroup;
        Merged.Control = (uint16_t)((Merged.Control & ~kSeGroupDefaulted) | (Mod.Control & kSeGroupDefaulted));
    }
    if (SecInfo & kSecInfoDacl) {
        Merged.Dacl = Mod.Dacl;
        Merged.HasDacl = Mod.HasDacl;
        Merged.Control = (uint16_t)((Merged.Control & ~(kSeDaclPresent | kSeDaclDefaulted)) |
                                    (Mod.Control & (kSeDaclPresent | kSeDaclDefaulted)));
    }
    if (SecInfo & kSecInfoProtDacl)   Merged.Control |= kSeDaclProtected;
    if (SecInfo & kSecInfoUnprotDacl) Merged.Control &= ~kSeDaclProtected;

    if (SecInfo & (kSecInfoSacl | kSecInfoLabel)) {
        Merged.Sacl = Mod.Sacl;
        Merged.HasSacl = Mod.HasSacl;
        Merged.Control = (uint16_t)((Merged.Control & ~(kSeSaclPresent | kSeSaclDefaulted)) |
                                    (Mod.Control & (kSeSaclPresent | kSeSaclDefaulted)));
    }
    if (SecInfo & kSecInfoProtSacl)   Merged.Control |= kSeSaclProtected;
    if (SecInfo & kSecInfoUnprotSacl) Merged.Control &= ~kSeSaclProtected;

    uint32_t NewSdSize = 0;
    const uint64_t NewSdVa = SeSddl::BuildSelfRelativeSd(
        Uc,
        Merged.Control,
        (Merged.HasOwner && !Merged.Owner.empty()) ? Merged.Owner.data() : nullptr,
        (Merged.HasOwner && !Merged.Owner.empty()) ? (uint32_t)Merged.Owner.size() : 0u,
        (Merged.HasGroup && !Merged.Group.empty()) ? Merged.Group.data() : nullptr,
        (Merged.HasGroup && !Merged.Group.empty()) ? (uint32_t)Merged.Group.size() : 0u,
        (Merged.HasSacl && !Merged.Sacl.empty()) ? Merged.Sacl.data() : nullptr,
        (Merged.HasSacl && !Merged.Sacl.empty()) ? (uint32_t)Merged.Sacl.size() : 0u,
        (Merged.HasDacl && !Merged.Dacl.empty()) ? Merged.Dacl.data() : nullptr,
        (Merged.HasDacl && !Merged.Dacl.empty()) ? (uint32_t)Merged.Dacl.size() : 0u,
        NewSdSize,
        'dSeS');
    if (!NewSdVa) {
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES
    }

    // Do NOT free OldSdVa; caller manages lifetime of prior descriptor.
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)ObjectsSecurityDescriptor, &NewSdVa, sizeof(NewSdVa))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------------------------------------------------------------------------
// 6. ZwQuerySecurityObject / NtQuerySecurityObject (SecurityInformation is VALUE!)
// ---------------------------------------------------------------------------
NTSTATUS h_ZwQuerySecurityObject(
    HANDLE Handle,
    SECURITY_INFORMATION SecurityInformation,
    PSECURITY_DESCRIPTOR SecurityDescriptor,
    ULONG Length,
    PULONG LengthNeeded)
{
    uc_engine* Uc = GetActiveEngine();
    if (!Handle) return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    if (!LengthNeeded) return STATUS_INVALID_PARAMETER;

    uint16_t Ctrl = kSeSelfRelative;
    std::vector<uint8_t> Owner, Group, Dacl, Sacl;

    if (SecurityInformation & kSecInfoOwner) {
        Owner.resize(12u, 0);
        WriteSingleSubAuthSid(Owner.data(), 5u, 18u); // S-1-5-18
    }
    if (SecurityInformation & kSecInfoGroup) {
        Group.resize(12u, 0);
        WriteSingleSubAuthSid(Group.data(), 5u, 18u); // S-1-5-18
    }
    if (SecurityInformation & kSecInfoDacl) {
        Ctrl |= kSeDaclPresent;
        Dacl.resize(sizeof(ACL) + 20u, 0);
        auto* AclHdr = (ACL*)Dacl.data();
        AclHdr->AclRevision = 2u;
        AclHdr->AclSize = (WORD)Dacl.size();
        AclHdr->AceCount = 1u;
        Dacl[8] = 0x00u; // ACCESS_ALLOWED_ACE_TYPE
        Dacl[9] = 0x00u;
        const uint16_t AceSz = 20u;
        const uint32_t Mask = 0x001FFFFFu;
        std::memcpy(Dacl.data() + 10, &AceSz, 2);
        std::memcpy(Dacl.data() + 12, &Mask, 4);
        WriteSingleSubAuthSid(Dacl.data() + 16, 5u, 18u); // S-1-5-18
    }
    if (SecurityInformation & (kSecInfoSacl | kSecInfoLabel)) {
        Ctrl |= kSeSaclPresent;
        Sacl.resize(sizeof(ACL) + 20u, 0);
        auto* AclHdr = (ACL*)Sacl.data();
        AclHdr->AclRevision = 2u;
        AclHdr->AclSize = (WORD)Sacl.size();
        AclHdr->AceCount = 1u;
        Sacl[8] = kAceTypeMandatoryLabel;
        Sacl[9] = 0x00u;
        const uint16_t AceSz = 20u;
        const uint32_t Policy = 0x00000001u; // SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
        std::memcpy(Sacl.data() + 10, &AceSz, 2);
        std::memcpy(Sacl.data() + 12, &Policy, 4);
        WriteSingleSubAuthSid(Sacl.data() + 16, 16u, 0x4000u); // S-1-16-16384 (SI)
    }

    const uint32_t AlignedSacl  = Sacl.empty()  ? 0u : SeSddl::Align4((uint32_t)Sacl.size());
    const uint32_t AlignedDacl  = Dacl.empty()  ? 0u : SeSddl::Align4((uint32_t)Dacl.size());
    const uint32_t AlignedOwner = Owner.empty() ? 0u : SeSddl::Align4((uint32_t)Owner.size());
    const uint32_t AlignedGroup = Group.empty() ? 0u : SeSddl::Align4((uint32_t)Group.size());
    const uint32_t Needed = 20u + AlignedSacl + AlignedDacl + AlignedOwner + AlignedGroup;

    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)LengthNeeded, &Needed, sizeof(Needed))) {
        return STATUS_INVALID_PARAMETER;
    }
    if (Length < Needed) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (!SecurityDescriptor) {
        return STATUS_INVALID_PARAMETER;
    }

    std::vector<uint8_t> SdBuf(Needed, 0);
    SdBuf[0] = SECURITY_DESCRIPTOR_REVISION;
    std::memcpy(SdBuf.data() + 2, &Ctrl, sizeof(Ctrl));
    uint32_t Cursor = 20u;
    if (!Sacl.empty()) {
        std::memcpy(SdBuf.data() + 12, &Cursor, 4);
        std::memcpy(SdBuf.data() + Cursor, Sacl.data(), Sacl.size());
        Cursor += AlignedSacl;
    }
    if (!Dacl.empty()) {
        std::memcpy(SdBuf.data() + 16, &Cursor, 4);
        std::memcpy(SdBuf.data() + Cursor, Dacl.data(), Dacl.size());
        Cursor += AlignedDacl;
    }
    if (!Owner.empty()) {
        std::memcpy(SdBuf.data() + 4, &Cursor, 4);
        std::memcpy(SdBuf.data() + Cursor, Owner.data(), Owner.size());
        Cursor += AlignedOwner;
    }
    if (!Group.empty()) {
        std::memcpy(SdBuf.data() + 8, &Cursor, 4);
        std::memcpy(SdBuf.data() + Cursor, Group.data(), Group.size());
        Cursor += AlignedGroup;
    }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptor, SdBuf.data(), SdBuf.size())
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------------------------------------------------------------------------
// 7. Token Handle Table & Token APIs
// ---------------------------------------------------------------------------
NTSTATUS h_ZwOpenProcessTokenEx(
    HANDLE ProcessHandle,
    ACCESS_MASK DesiredAccess,
    ULONG HandleAttributes,
    PHANDLE TokenHandle)
{
    uc_engine* Uc = GetActiveEngine();
    if (!TokenHandle) return STATUS_INVALID_PARAMETER;
    uint64_t Zero = 0;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)TokenHandle, &Zero, sizeof(Zero));

    const uint64_t ProcUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
    if (!ProcUc) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }
    // Never hold gTokenHandleMu across PsReferencePrimaryToken or ObCallbackManager.
    PACCESS_TOKEN Tok = h_PsReferencePrimaryToken((_EPROCESS*)ProcUc);
    if (!Tok) {
        return (NTSTATUS)0xC0000001L; // STATUS_UNSUCCESSFUL
    }

    uint64_t RawH = 0;
    {
        std::lock_guard<std::mutex> Guard(gTokenHandleMu);
        RawH = gNextTokenHandle++;
        if (HandleAttributes & kObjKernelHandle) {
            RawH |= kKernelHandleBit;
        }
        gTokenHandleMap[RawH] = (uint64_t)Tok;
    }

    const ACCESS_MASK Granted = DesiredAccess ? DesiredAccess : 0x000F01FFu;
    ObCallbackManager::RecordHandleGrantedAccess((HANDLE)RawH, Granted, HandleAttributes);
    if (!UnicornMem::WriteGuestBytes(Uc, (uint64_t)TokenHandle, &RawH, sizeof(RawH))) {
        {
            std::lock_guard<std::mutex> Guard(gTokenHandleMu);
            gTokenHandleMap.erase(RawH);
        }
        ObCallbackManager::EraseHandleGrantedAccess((HANDLE)RawH);
        return STATUS_INVALID_PARAMETER;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwOpenProcessToken(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, PHANDLE TokenHandle) {
    return h_ZwOpenProcessTokenEx(ProcessHandle, DesiredAccess, 0u, TokenHandle);
}

NTSTATUS h_ZwOpenThreadTokenEx(
    HANDLE ThreadHandle,
    ACCESS_MASK DesiredAccess,
    BOOLEAN OpenAsSelf,
    ULONG HandleAttributes,
    PHANDLE TokenHandle)
{
    (void)DesiredAccess; (void)OpenAsSelf; (void)HandleAttributes;
    uc_engine* Uc = GetActiveEngine();
    if (!TokenHandle) return STATUS_INVALID_PARAMETER;
    uint64_t Zero = 0;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)TokenHandle, &Zero, sizeof(Zero));

    if (!IsValidThreadHandle(ThreadHandle)) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }
    return STATUS_NO_TOKEN;
}

NTSTATUS h_ZwOpenThreadToken(HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, BOOLEAN OpenAsSelf, PHANDLE TokenHandle) {
    return h_ZwOpenThreadTokenEx(ThreadHandle, DesiredAccess, OpenAsSelf, 0u, TokenHandle);
}

NTSTATUS h_ZwQueryInformationToken(
    HANDLE TokenHandle,
    TOKEN_INFORMATION_CLASS TokenInformationClass,
    PVOID TokenInformation,
    ULONG TokenInformationLength,
    PULONG ReturnLength)
{
    uc_engine* Uc = GetActiveEngine();
    if (!ReturnLength) return STATUS_INVALID_PARAMETER;
    uint32_t Zero = 0;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLength, &Zero, sizeof(Zero));

    uint64_t TokUc = 0;
    if (!SeSecurityOps::LookupSyntheticTokenHandle(TokenHandle, TokUc)) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    const ULONG Cls = (ULONG)TokenInformationClass;
    std::vector<uint8_t> Buf;
    std::vector<std::pair<size_t, size_t>> Relocs; // (ptr field offset, target offset)

    switch (Cls) {
    case 1: // TokenUser
        Buf.assign(28u, 0);
        Relocs.emplace_back(0u, 16u);
        WriteSingleSubAuthSid(Buf.data() + 16, 5u, 18u); // S-1-5-18
        break;
    case 2: // TokenGroups
    case 11: // TokenRestrictedSids
        Buf.assign(16u, 0);
        break;
    case 3: { // TokenPrivileges
        const uint32_t AllocSize = (uint32_t)(sizeof(TOKEN_PRIVILEGES) + 4u * sizeof(LUID_AND_ATTRIBUTES));
        Buf.assign(AllocSize, 0);
        auto* Priv = (TOKEN_PRIVILEGES*)Buf.data();
        Priv->PrivilegeCount = 5u;
        constexpr DWORD kPrivAttrs = SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT;
        Priv->Privileges[0] = { { 20, 0 }, kPrivAttrs };
        Priv->Privileges[1] = { { 19, 0 }, kPrivAttrs };
        Priv->Privileges[2] = { { 14, 0 }, kPrivAttrs };
        Priv->Privileges[3] = { { 23, 0 }, kPrivAttrs };
        Priv->Privileges[4] = { { 16, 0 }, kPrivAttrs };
        break;
    }
    case 4: // TokenOwner
    case 5: // TokenPrimaryGroup
        Buf.assign(20u, 0);
        Relocs.emplace_back(0u, 8u);
        WriteSingleSubAuthSid(Buf.data() + 8, 5u, 18u); // S-1-5-18
        break;
    case 6: // TokenDefaultDacl (PACL = nullptr)
        Buf.assign(8u, 0);
        break;
    case 7: { // TokenSource ("SYSTEM\0\0" + LUID{0x3E7, 0})
        Buf.assign(16u, 0);
        std::memcpy(Buf.data(), "SYSTEM", 6u);
        const LUID SrcId = { 0x3E7u, 0 };
        std::memcpy(Buf.data() + 8, &SrcId, sizeof(SrcId));
        break;
    }
    case 8: { // TokenType (TokenPrimary = 1)
        const ULONG Val = 1u;
        Buf.resize(4u);
        std::memcpy(Buf.data(), &Val, 4u);
        break;
    }
    case 9: { // TokenImpersonationLevel (SecurityImpersonation = 2)
        const ULONG Val = 2u;
        Buf.resize(4u);
        std::memcpy(Buf.data(), &Val, 4u);
        break;
    }
    case 10: { // TokenStatistics
        Buf.assign(sizeof(TOKEN_STATISTICS), 0);
        auto* Stats = (TOKEN_STATISTICS*)Buf.data();
        Stats->TokenId.LowPart = 0x3E7u;
        Stats->AuthenticationId.LowPart = 0x3E7u;
        Stats->TokenType = TokenPrimary;
        Stats->PrivilegeCount = 5u;
        break;
    }
    case 17: { // TokenOrigin (LUID{0x3E7, 0})
        Buf.assign(8u, 0);
        const LUID OriginId = { 0x3E7u, 0 };
        std::memcpy(Buf.data(), &OriginId, sizeof(OriginId));
        break;
    }
    case 18: { // TokenElevationType (TokenElevationTypeFull = 2)
        const ULONG Val = 2u;
        Buf.resize(4u);
        std::memcpy(Buf.data(), &Val, 4u);
        break;
    }
    case 20: // TokenElevation (1)
    case 27: { // TokenMandatoryPolicy (TOKEN_MANDATORY_POLICY_NO_WRITE_UP = 1)
        const ULONG Val = 1u;
        Buf.resize(4u);
        std::memcpy(Buf.data(), &Val, 4u);
        break;
    }
    case 25: { // TokenIntegrityLevel (TOKEN_MANDATORY_LABEL + S-1-16-16384)
        Buf.assign(28u, 0);
        Relocs.emplace_back(0u, 16u);
        const DWORD Attrs = 0x60u; // SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED
        std::memcpy(Buf.data() + 8, &Attrs, sizeof(Attrs));
        WriteSingleSubAuthSid(Buf.data() + 16, 16u, 0x4000u); // S-1-16-16384
        break;
    }
    case 12: // TokenSessionId
    case 15: // TokenSandBoxInert
    case 21: // TokenHasRestrictions
    case 23: // TokenVirtualizationAllowed
    case 24: // TokenVirtualizationEnabled
    case 26: // TokenUIAccess
    case 29: // TokenIsAppContainer
        Buf.assign(4u, 0);
        break;
    default:
        return STATUS_INVALID_INFO_CLASS;
    }

    const ULONG Needed = (ULONG)Buf.size();
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLength, &Needed, sizeof(Needed));
    if (TokenInformationLength < Needed) {
        return STATUS_BUFFER_TOO_SMALL;
    }
    if (!TokenInformation) {
        return STATUS_INVALID_PARAMETER;
    }

    const uint64_t CallerBufVa = (uint64_t)TokenInformation;
    for (const auto& [PtrOff, TargetOff] : Relocs) {
        const uint64_t GuestPtr = CallerBufVa + TargetOff;
        std::memcpy(Buf.data() + PtrOff, &GuestPtr, sizeof(GuestPtr));
    }
    return UnicornMem::WriteGuestBytes(Uc, CallerBufVa, Buf.data(), Buf.size())
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

PACCESS_TOKEN h_PsReferenceImpersonationToken(
    PVOID Thread,
    PBOOLEAN CopyOnOpen,
    PBOOLEAN EffectiveOnly,
    PSECURITY_IMPERSONATION_LEVEL ImpersonationLevel)
{
    (void)Thread;
    uc_engine* Uc = GetActiveEngine();
    if (CopyOnOpen) {
        const BOOLEAN FalseVal = FALSE;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)CopyOnOpen, &FalseVal, sizeof(FalseVal));
    }
    if (EffectiveOnly) {
        const BOOLEAN FalseVal = FALSE;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)EffectiveOnly, &FalseVal, sizeof(FalseVal));
    }
    if (ImpersonationLevel) {
        const ULONG ZeroVal = 0u;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)ImpersonationLevel, &ZeroVal, sizeof(ZeroVal));
    }
    return nullptr;
}

// ---------------------------------------------------------------------------
// 8. Logon Session Termination Callbacks
// ---------------------------------------------------------------------------
NTSTATUS RegisterLogonRoutineImpl(PVOID CallbackRoutine, PVOID CallbackContext, bool IsEx) {
    if (!CallbackRoutine) return STATUS_INVALID_PARAMETER;
    const uint64_t RoutineVa = (uint64_t)CallbackRoutine;
    const uint64_t ContextVa = IsEx ? (uint64_t)CallbackContext : 0ULL;
    std::lock_guard<std::mutex> Guard(gLogonTermMu);
    for (const auto& E : gLogonTermRoutines) {
        if (E.Routine == RoutineVa && E.Context == ContextVa && E.IsEx == IsEx) {
            return STATUS_SUCCESS;
        }
    }
    if (gLogonTermRoutines.size() >= kMaxLogonTermRoutines) {
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES
    }
    gLogonTermRoutines.push_back({ RoutineVa, ContextVa, IsEx });
    return STATUS_SUCCESS;
}

NTSTATUS UnregisterLogonRoutineImpl(PVOID CallbackRoutine, PVOID CallbackContext, bool IsEx) {
    if (!CallbackRoutine) return STATUS_INVALID_PARAMETER;
    const uint64_t RoutineVa = (uint64_t)CallbackRoutine;
    const uint64_t ContextVa = IsEx ? (uint64_t)CallbackContext : 0ULL;
    std::lock_guard<std::mutex> Guard(gLogonTermMu);
    auto It = std::find_if(gLogonTermRoutines.begin(), gLogonTermRoutines.end(),
        [&](const LogonTermEntry& E) {
            return E.Routine == RoutineVa && E.Context == ContextVa && E.IsEx == IsEx;
        });
    if (It == gLogonTermRoutines.end()) {
        return STATUS_NOT_FOUND;
    }
    gLogonTermRoutines.erase(It);
    return STATUS_SUCCESS;
}

NTSTATUS h_SeRegisterLogonSessionTerminatedRoutine(PVOID CallbackRoutine) {
    return RegisterLogonRoutineImpl(CallbackRoutine, nullptr, false);
}

NTSTATUS h_SeUnregisterLogonSessionTerminatedRoutine(PVOID CallbackRoutine) {
    return UnregisterLogonRoutineImpl(CallbackRoutine, nullptr, false);
}

NTSTATUS h_SeRegisterLogonSessionTerminatedRoutineEx(PVOID CallbackRoutine, PVOID CallbackContext) {
    return RegisterLogonRoutineImpl(CallbackRoutine, CallbackContext, true);
}

NTSTATUS h_SeUnregisterLogonSessionTerminatedRoutineEx(PVOID CallbackRoutine, PVOID CallbackContext) {
    return UnregisterLogonRoutineImpl(CallbackRoutine, CallbackContext, true);
}

} // namespace

namespace SeSecurityOps {

bool LookupSyntheticTokenHandle(HANDLE Handle, uint64_t& OutTokenUc) {
    OutTokenUc = 0;
    if (!Handle) return false;
    std::lock_guard<std::mutex> Guard(gTokenHandleMu);
    auto It = gTokenHandleMap.find((uint64_t)(uintptr_t)Handle);
    if (It == gTokenHandleMap.end()) return false;
    OutTokenUc = It->second;
    return true;
}

bool CloseSyntheticTokenHandle(HANDLE Handle) {
    if (!Handle) return false;
    bool Erased = false;
    {
        std::lock_guard<std::mutex> Guard(gTokenHandleMu);
        Erased = gTokenHandleMap.erase((uint64_t)(uintptr_t)Handle) > 0;
    }
    if (Erased) {
        ObCallbackManager::EraseHandleGrantedAccess(Handle);
    }
    return Erased;
}

void ResetAll() {
    {
        std::lock_guard<std::mutex> Guard(gTokenHandleMu);
        gTokenHandleMap.clear();
        gNextTokenHandle = kTokenHandleBase;
    }
    {
        std::lock_guard<std::mutex> Guard(gLogonTermMu);
        gLogonTermRoutines.clear();
    }
}

void RegisterExports() {
    Provider::AddFuncImpl("RtlAddMandatoryAce", h_RtlAddMandatoryAce);
    Provider::AddFuncImpl("RtlQueryInformationAcl", h_RtlQueryInformationAcl);
    Provider::AddFuncImpl("RtlGetAce", h_RtlGetAce);
    Provider::AddFuncImpl("RtlMapGenericMask", h_RtlMapGenericMask);
    Provider::AddFuncImpl("SeSetSecurityDescriptorInfo", h_SeSetSecurityDescriptorInfo);
    Provider::AddFuncImpl("ZwQuerySecurityObject", h_ZwQuerySecurityObject);
    Provider::AddFuncImpl("NtQuerySecurityObject", h_ZwQuerySecurityObject);
    Provider::AddFuncImpl("ZwOpenProcessToken", h_ZwOpenProcessToken);
    Provider::AddFuncImpl("NtOpenProcessToken", h_ZwOpenProcessToken);
    Provider::AddFuncImpl("ZwOpenProcessTokenEx", h_ZwOpenProcessTokenEx);
    Provider::AddFuncImpl("NtOpenProcessTokenEx", h_ZwOpenProcessTokenEx);
    Provider::AddFuncImpl("ZwOpenThreadToken", h_ZwOpenThreadToken);
    Provider::AddFuncImpl("NtOpenThreadToken", h_ZwOpenThreadToken);
    Provider::AddFuncImpl("ZwOpenThreadTokenEx", h_ZwOpenThreadTokenEx);
    Provider::AddFuncImpl("NtOpenThreadTokenEx", h_ZwOpenThreadTokenEx);
    Provider::AddFuncImpl("ZwQueryInformationToken", h_ZwQueryInformationToken);
    Provider::AddFuncImpl("NtQueryInformationToken", h_ZwQueryInformationToken);
    Provider::AddFuncImpl("PsReferenceImpersonationToken", h_PsReferenceImpersonationToken);
    Provider::AddFuncImpl("SeRegisterLogonSessionTerminatedRoutine", h_SeRegisterLogonSessionTerminatedRoutine);
    Provider::AddFuncImpl("SeUnregisterLogonSessionTerminatedRoutine", h_SeUnregisterLogonSessionTerminatedRoutine);
    Provider::AddFuncImpl("SeRegisterLogonSessionTerminatedRoutineEx", h_SeRegisterLogonSessionTerminatedRoutineEx);
    Provider::AddFuncImpl("SeUnregisterLogonSessionTerminatedRoutineEx", h_SeUnregisterLogonSessionTerminatedRoutineEx);
}

} // namespace SeSecurityOps
