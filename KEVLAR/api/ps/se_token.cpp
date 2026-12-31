#include "include/unaligned_io.h"
#include "se_token.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"

TOKEN_PRIVILEGES kernelToken[31] = { 0 };

NTSTATUS h_SeQueryInformationToken(PACCESS_TOKEN Token, TOKEN_INFORMATION_CLASS TokenInformationClass, PVOID* TokenInformation) {
    auto HostTokenInfo = TokenInformation ? UcPtr(TokenInformation) : nullptr;
    if (!HostTokenInfo)
        return (NTSTATUS)0xC000000D;
    if (!Token || !UnicornMem::UcToHost((uint64_t)Token)) {
        *HostTokenInfo = nullptr;
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }
    Logger::Log("{CYN}\tToken : %llx - Class : %d{RESET}\n", (const void*)Token, (int)TokenInformationClass);

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    auto WriteSidAtOffset = [](uint8_t* Base, uint8_t AuthLastByte, DWORD SubAuth0) {
        Base[0] = 1; // Revision
        Base[1] = 1; // SubAuthorityCount
        memset(Base + 2, 0, 5);
        Base[7] = AuthLastByte;
        WriteLe<DWORD>(Base + 8, static_cast<DWORD>(SubAuth0));
    };

    ULONG Cls = (ULONG)TokenInformationClass;
    if (Cls == 1) { // TokenUser
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 64);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 64);
        WriteLe<uint64_t>(HostBuf + 0, static_cast<uint64_t>(BufUc + 16)); // SID_AND_ATTRIBUTES.Sid
        WriteLe<DWORD>(HostBuf + 8, static_cast<DWORD>(0));             // Attributes
        WriteSidAtOffset(HostBuf + 16, 5, 18);  // S-1-5-18 (LocalSystem)
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 2) { // TokenGroups
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 32);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 32);
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 3) { // TokenPrivileges
        ULONG AllocSize = sizeof(TOKEN_PRIVILEGES) + 5 * sizeof(LUID_AND_ATTRIBUTES);
        uint64_t PrivBuf = UnicornMem::AllocatePool(Uc, AllocSize);
        auto HostPriv = (TOKEN_PRIVILEGES*)UnicornMem::UcToHost(PrivBuf);
        if (!PrivBuf || !HostPriv)
            return (NTSTATUS)0xC000009A;
        memset(HostPriv, 0, AllocSize);
        HostPriv->PrivilegeCount = 5;
        HostPriv->Privileges[0] = { {20, 0}, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[1] = { {19, 0}, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[2] = { {14, 0}, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[3] = { {23, 0}, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        HostPriv->Privileges[4] = { {16, 0}, SE_PRIVILEGE_ENABLED | SE_PRIVILEGE_ENABLED_BY_DEFAULT };
        *HostTokenInfo = (PVOID)PrivBuf;
        return 0;
    } else if (Cls == 20) { // TokenElevation
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 16);
        auto* HostBuf = (DWORD*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 16);
        *HostBuf = 1;
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 25) { // TokenIntegrityLevel (TOKEN_MANDATORY_LABEL)
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 64);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 64);
        WriteLe<uint64_t>(HostBuf + 0, static_cast<uint64_t>(BufUc + 16));   // Label.Sid
        WriteLe<DWORD>(HostBuf + 8, static_cast<DWORD>(0x60));            // SE_GROUP_INTEGRITY | SE_GROUP_INTEGRITY_ENABLED
        WriteSidAtOffset(HostBuf + 16, 16, 0x4000); // S-1-16-16384 (System Mandatory Level)
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 6) { // TokenDefaultDacl (PACL = nullptr, 8B)
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 8);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 8);
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 7) { // TokenSource ("SYSTEM\0\0" + LUID{0x3E7,0}, 16B)
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 16);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 16);
        memcpy(HostBuf, "SYSTEM", 6);
        LUID SrcId = { 0x3E7u, 0 };
        memcpy(HostBuf + 8, &SrcId, sizeof(SrcId));
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 11) { // TokenRestrictedSids (GroupCount=0, 16B)
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 16);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 16);
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 17) { // TokenOrigin (8-byte LUID{0x3E7, 0})
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 8);
        auto* HostBuf = (LUID*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        *HostBuf = { 0x3E7u, 0 };
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 18) { // TokenElevationType (TokenElevationTypeFull = 2)
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 4);
        auto* HostBuf = (ULONG*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        *HostBuf = 2u;
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 27) { // TokenMandatoryPolicy (NO_WRITE_UP = 1, 4B)
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 4);
        auto* HostBuf = (ULONG*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        *HostBuf = 1u;
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 4 || Cls == 5) { // TokenOwner / TokenPrimaryGroup
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 48);
        auto* HostBuf = (uint8_t*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 48);
        WriteLe<uint64_t>(HostBuf + 0, static_cast<uint64_t>(BufUc + 16));
        WriteSidAtOffset(HostBuf + 16, 5, 18); // S-1-5-18
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 8) { // TokenType
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 16);
        auto* HostBuf = (ULONG*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf) return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 16);
        *HostBuf = 1; // TokenPrimary
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 9) { // TokenImpersonationLevel
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 16);
        auto* HostBuf = (ULONG*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf) return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 16);
        *HostBuf = 2; // SecurityImpersonation
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 10) { // TokenStatistics
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, sizeof(TOKEN_STATISTICS));
        auto* HostBuf = (TOKEN_STATISTICS*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf) return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, sizeof(TOKEN_STATISTICS));
        HostBuf->TokenId.LowPart = 0x3E7; // SYSTEM_LUID
        HostBuf->AuthenticationId.LowPart = 0x3E7;
        HostBuf->TokenType = TokenPrimary;
        HostBuf->PrivilegeCount = 5;
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    } else if (Cls == 12 || Cls == 15 || Cls == 21 || Cls == 22 || Cls == 23 || Cls == 24 || Cls == 26 || Cls == 29) {
        uint64_t BufUc = UnicornMem::AllocatePool(Uc, 16);
        auto* HostBuf = (ULONG*)UnicornMem::UcToHost(BufUc);
        if (!BufUc || !HostBuf)
            return (NTSTATUS)0xC000009A;
        memset(HostBuf, 0, 16);
        *HostBuf = (Cls == 22) ? 1u : 0u; // TokenAccessInformation / SessionId=0 / VirtualizationEnabled=0
        *HostTokenInfo = (PVOID)BufUc;
        return 0;
    }

    *HostTokenInfo = nullptr;
    return (NTSTATUS)0xC0000003; // STATUS_INVALID_INFO_CLASS
}

namespace {

bool ExtractValidSidBytes(const uint8_t* HostSid, uint64_t MaxAvail, ULONG& OutLen) {
    OutLen = 0;
    if (!HostSid || MaxAvail < 8)
        return false;
    if (HostSid[0] != SID_REVISION || HostSid[1] > SID_MAX_SUB_AUTHORITIES)
        return false;
    ULONG Needed = 8u + 4u * (ULONG)HostSid[1];
    if (Needed > MaxAvail)
        return false;
    OutLen = Needed;
    return true;
}

bool ExtractValidAclBytes(const uint8_t* HostAcl, uint64_t MaxAvail, ULONG& OutLen) {
    OutLen = 0;
    if (!HostAcl || MaxAvail < sizeof(ACL))
        return false;
    const auto* AclHdr = (const ACL*)HostAcl;
    if (AclHdr->AclRevision < 2 || AclHdr->AclRevision > 4 || AclHdr->AclSize < sizeof(ACL))
        return false;
    if ((uint64_t)AclHdr->AclSize > MaxAvail)
        return false;
    OutLen = AclHdr->AclSize;
    return true;
}

uint64_t QueryMappedMaxBytesFromVa(uint64_t GuestVa) {
    if (!GuestVa) return 0;
    uint64_t Base = 0, Sz = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(GuestVa, Base, Host, Sz) && GuestVa >= Base && GuestVa < Base + Sz) {
        return (Base + Sz) - GuestVa;
    }
    {
        std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        for (const auto& Reg : UnicornEmu::MappedRegions) {
            if (GuestVa >= Reg.UcBase && GuestVa < Reg.UcBase + Reg.Size)
                return (Reg.UcBase + Reg.Size) - GuestVa;
        }
    }
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (GuestVa >= Mod.UcBase && GuestVa < Mod.UcBase + Mod.Size)
            return (Mod.UcBase + Mod.Size) - GuestVa;
    }
    return 0x1000ULL - (GuestVa & 0xFFFULL);
}

} // namespace

NTSTATUS h_SeCaptureSecurityDescriptor(PSECURITY_DESCRIPTOR OriginalSecurityDescriptor, char CurrentMode, ULONG PoolType, BOOLEAN CaptureIfKernel, PSECURITY_DESCRIPTOR* CapturedSecurityDescriptor) {
    (void)PoolType;
    auto* HostOut = CapturedSecurityDescriptor ? UcPtr(CapturedSecurityDescriptor) : nullptr;
    if (!HostOut)
        return STATUS_INVALID_PARAMETER;
    *HostOut = nullptr;
    if (!OriginalSecurityDescriptor)
        return STATUS_SUCCESS;
    if (CurrentMode == 0 && !CaptureIfKernel) {
        *HostOut = OriginalSecurityDescriptor;
        return STATUS_SUCCESS;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    uint64_t OrigVa = (uint64_t)OriginalSecurityDescriptor;
    auto* HostOrig = (const uint8_t*)UnicornMem::UcToHost(OrigVa);
    if (!HostOrig)
        return STATUS_ACCESS_VIOLATION;
    uint64_t MaxSdAvail = QueryMappedMaxBytesFromVa(OrigVa);
    if (MaxSdAvail < 20)
        return STATUS_ACCESS_VIOLATION;
    if (HostOrig[0] != SECURITY_DESCRIPTOR_REVISION)
        return (NTSTATUS)0xC0000058L; // STATUS_UNKNOWN_REVISION

    uint16_t Control = ReadLe<uint16_t>(HostOrig + 2);
    const uint8_t* OwnerPtr = nullptr; ULONG OwnerLen = 0;
    const uint8_t* GroupPtr = nullptr; ULONG GroupLen = 0;
    const uint8_t* SaclPtr  = nullptr; ULONG SaclLen  = 0;
    const uint8_t* DaclPtr  = nullptr; ULONG DaclLen  = 0;

    if (Control & SE_SELF_RELATIVE) {
        uint32_t OwnerOff = ReadLe<uint32_t>(HostOrig + 4);
        uint32_t GroupOff = ReadLe<uint32_t>(HostOrig + 8);
        uint32_t SaclOff  = ReadLe<uint32_t>(HostOrig + 12);
        uint32_t DaclOff  = ReadLe<uint32_t>(HostOrig + 16);

        if (OwnerOff != 0) {
            if (OwnerOff < 20 || OwnerOff >= MaxSdAvail ||
                !ExtractValidSidBytes(HostOrig + OwnerOff, MaxSdAvail - OwnerOff, OwnerLen))
                return STATUS_INVALID_SID;
            OwnerPtr = HostOrig + OwnerOff;
        }
        if (GroupOff != 0) {
            if (GroupOff < 20 || GroupOff >= MaxSdAvail ||
                !ExtractValidSidBytes(HostOrig + GroupOff, MaxSdAvail - GroupOff, GroupLen))
                return STATUS_INVALID_SID;
            GroupPtr = HostOrig + GroupOff;
        }
        if ((Control & SE_SACL_PRESENT) && SaclOff != 0) {
            if (SaclOff < 20 || SaclOff >= MaxSdAvail ||
                !ExtractValidAclBytes(HostOrig + SaclOff, MaxSdAvail - SaclOff, SaclLen))
                return (NTSTATUS)0xC0000077L; // STATUS_INVALID_ACL
            SaclPtr = HostOrig + SaclOff;
        }
        if ((Control & SE_DACL_PRESENT) && DaclOff != 0) {
            if (DaclOff < 20 || DaclOff >= MaxSdAvail ||
                !ExtractValidAclBytes(HostOrig + DaclOff, MaxSdAvail - DaclOff, DaclLen))
                return (NTSTATUS)0xC0000077L; // STATUS_INVALID_ACL
            DaclPtr = HostOrig + DaclOff;
        }
    } else {
        if (MaxSdAvail < sizeof(SECURITY_DESCRIPTOR))
            return STATUS_ACCESS_VIOLATION;
        const auto* Abs = (const SECURITY_DESCRIPTOR*)HostOrig;
        if (Abs->Owner) {
            uint64_t Va = (uint64_t)Abs->Owner;
            OwnerPtr = (const uint8_t*)UnicornMem::UcToHost(Va);
            if (!OwnerPtr || !ExtractValidSidBytes(OwnerPtr, QueryMappedMaxBytesFromVa(Va), OwnerLen))
                return OwnerPtr ? STATUS_INVALID_SID : STATUS_ACCESS_VIOLATION;
        }
        if (Abs->Group) {
            uint64_t Va = (uint64_t)Abs->Group;
            GroupPtr = (const uint8_t*)UnicornMem::UcToHost(Va);
            if (!GroupPtr || !ExtractValidSidBytes(GroupPtr, QueryMappedMaxBytesFromVa(Va), GroupLen))
                return GroupPtr ? STATUS_INVALID_SID : STATUS_ACCESS_VIOLATION;
        }
        if ((Control & SE_SACL_PRESENT) && Abs->Sacl) {
            uint64_t Va = (uint64_t)Abs->Sacl;
            SaclPtr = (const uint8_t*)UnicornMem::UcToHost(Va);
            if (!SaclPtr || !ExtractValidAclBytes(SaclPtr, QueryMappedMaxBytesFromVa(Va), SaclLen))
                return SaclPtr ? (NTSTATUS)0xC0000077L : STATUS_ACCESS_VIOLATION;
        }
        if ((Control & SE_DACL_PRESENT) && Abs->Dacl) {
            uint64_t Va = (uint64_t)Abs->Dacl;
            DaclPtr = (const uint8_t*)UnicornMem::UcToHost(Va);
            if (!DaclPtr || !ExtractValidAclBytes(DaclPtr, QueryMappedMaxBytesFromVa(Va), DaclLen))
                return DaclPtr ? (NTSTATUS)0xC0000077L : STATUS_ACCESS_VIOLATION;
        }
    }

    auto Align4 = [](ULONG V) -> ULONG { return (V + 3u) & ~3u; };
    ULONG TotalBytes = 20u + Align4(SaclLen) + Align4(DaclLen) + Align4(OwnerLen) + Align4(GroupLen);
    uint64_t NewSdUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'cSeS');
    auto* Out = NewSdUc ? (uint8_t*)UnicornMem::UcToHost(NewSdUc) : nullptr;
    if (!NewSdUc || !Out)
        return (NTSTATUS)0xC000009AL;

    memset(Out, 0, TotalBytes);
    Out[0] = SECURITY_DESCRIPTOR_REVISION;
    Out[1] = HostOrig[1];
    WriteLe<uint16_t>(Out + 2, static_cast<uint16_t>((uint16_t)(Control | SE_SELF_RELATIVE)));

    ULONG Cursor = 20u;
    if (SaclPtr && SaclLen > 0) {
        WriteLe<uint32_t>(Out + 12, static_cast<uint32_t>(Cursor));
        memcpy(Out + Cursor, SaclPtr, SaclLen);
        Cursor += Align4(SaclLen);
    }
    if (DaclPtr && DaclLen > 0) {
        WriteLe<uint32_t>(Out + 16, static_cast<uint32_t>(Cursor));
        memcpy(Out + Cursor, DaclPtr, DaclLen);
        Cursor += Align4(DaclLen);
    }
    if (OwnerPtr && OwnerLen > 0) {
        WriteLe<uint32_t>(Out + 4, static_cast<uint32_t>(Cursor));
        memcpy(Out + Cursor, OwnerPtr, OwnerLen);
        Cursor += Align4(OwnerLen);
    }
    if (GroupPtr && GroupLen > 0) {
        WriteLe<uint32_t>(Out + 8, static_cast<uint32_t>(Cursor));
        memcpy(Out + Cursor, GroupPtr, GroupLen);
        Cursor += Align4(GroupLen);
    }

    *HostOut = (PSECURITY_DESCRIPTOR)NewSdUc;
    return STATUS_SUCCESS;
}

NTSTATUS h_SeReleaseSecurityDescriptor(PSECURITY_DESCRIPTOR CapturedSecurityDescriptor, char CurrentMode, BOOLEAN CaptureIfKernel) {
    if (!CapturedSecurityDescriptor)
        return STATUS_SUCCESS;
    if (CurrentMode != 0 || CaptureIfKernel) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        if (UnicornMem::IsTracked((uint64_t)CapturedSecurityDescriptor)) {
            UnicornMem::FreePool(Uc, (uint64_t)CapturedSecurityDescriptor);
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_SeQuerySecurityDescriptorInfo(PSECURITY_INFORMATION SecurityInformation, PSECURITY_DESCRIPTOR SecurityDescriptor, PULONG Length, PSECURITY_DESCRIPTOR* ObjectsSecurityDescriptor) {
    (void)SecurityInformation; (void)ObjectsSecurityDescriptor;
    auto* HostLen = Length ? UcPtr(Length) : nullptr;
    if (!HostLen)
        return STATUS_INVALID_PARAMETER;
    constexpr ULONG kMinSelfRelSdSize = 20; // sizeof(SECURITY_DESCRIPTOR_RELATIVE)
    if (*HostLen < kMinSelfRelSdSize || !SecurityDescriptor) {
        *HostLen = kMinSelfRelSdSize;
        return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL
    }
    auto* HostSd = (uint8_t*)UnicornMem::UcToHost((uint64_t)SecurityDescriptor);
    if (!HostSd)
        return STATUS_ACCESS_VIOLATION;
    memset(HostSd, 0, kMinSelfRelSdSize);
    HostSd[0] = SECURITY_DESCRIPTOR_REVISION;
    WriteLe<uint16_t>(HostSd + 2, static_cast<uint16_t>(SE_SELF_RELATIVE));
    *HostLen = kMinSelfRelSdSize;
    return STATUS_SUCCESS;
}

BOOLEAN h_SeValidSecurityDescriptor(ULONG Length, PSECURITY_DESCRIPTOR SecurityDescriptor) {
    if (!SecurityDescriptor || Length < 20)
        return FALSE;
    auto* HostSd = (const uint8_t*)UnicornMem::UcToHost((uint64_t)SecurityDescriptor);
    if (!HostSd || HostSd[0] != SECURITY_DESCRIPTOR_REVISION)
        return FALSE;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    if (!(Control & SE_SELF_RELATIVE))
        return FALSE;
    ULONG SubLen = 0;
    uint32_t OwnerOff = ReadLe<uint32_t>(HostSd + 4);
    uint32_t GroupOff = ReadLe<uint32_t>(HostSd + 8);
    uint32_t SaclOff  = ReadLe<uint32_t>(HostSd + 12);
    uint32_t DaclOff  = ReadLe<uint32_t>(HostSd + 16);
    if (OwnerOff && (OwnerOff < 20 || OwnerOff >= Length || !ExtractValidSidBytes(HostSd + OwnerOff, Length - OwnerOff, SubLen)))
        return FALSE;
    if (GroupOff && (GroupOff < 20 || GroupOff >= Length || !ExtractValidSidBytes(HostSd + GroupOff, Length - GroupOff, SubLen)))
        return FALSE;
    if ((Control & SE_SACL_PRESENT) && SaclOff && (SaclOff < 20 || SaclOff >= Length || !ExtractValidAclBytes(HostSd + SaclOff, Length - SaclOff, SubLen)))
        return FALSE;
    if ((Control & SE_DACL_PRESENT) && DaclOff && (DaclOff < 20 || DaclOff >= Length || !ExtractValidAclBytes(HostSd + DaclOff, Length - DaclOff, SubLen)))
        return FALSE;
    return TRUE;
}

NTSTATUS h_SeCreateClientSecurity(PVOID ClientThread, PSECURITY_QUALITY_OF_SERVICE ClientSecurityQos, BOOLEAN RemoteSession, PVOID ClientContext) {
    (void)ClientThread; (void)RemoteSession;
    auto* HostCtx = (uint8_t*)UnicornMem::UcToHost((uint64_t)ClientContext);
    if (!HostCtx)
        return STATUS_INVALID_PARAMETER;
    memset(HostCtx, 0, 0x40);
    if (ClientSecurityQos) {
        if (auto* HostQos = (const SECURITY_QUALITY_OF_SERVICE*)UnicornMem::UcToHost((uint64_t)ClientSecurityQos)) {
            memcpy(HostCtx, HostQos, sizeof(SECURITY_QUALITY_OF_SERVICE));
        }
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_SeImpersonateClientEx(PVOID ClientContext, PVOID ServerThread) {
    (void)ClientContext; (void)ServerThread;
    return STATUS_SUCCESS;
}

void h_SeImpersonateClient(PVOID ClientContext, PVOID ServerThread) {
    (void)ClientContext; (void)ServerThread;
}

BOOLEAN h_SeSinglePrivilegeCheck(LUID PrivilegeValue, char PreviousMode) {
    (void)PrivilegeValue; (void)PreviousMode;
    return TRUE;
}

BOOLEAN h_SePrivilegeCheck(PPRIVILEGE_SET RequiredPrivileges, PVOID SubjectSecurityContext, char AccessMode) {
    (void)RequiredPrivileges; (void)SubjectSecurityContext; (void)AccessMode;
    return TRUE;
}

static bool IsSystemTokenSubjectSid(const uint8_t* SidBytes, ULONG AvailLen) {
    if (!SidBytes || AvailLen < 12 || SidBytes[0] != 1) return false;
    if (SidBytes[2] != 0 || SidBytes[3] != 0 || SidBytes[4] != 0 || SidBytes[5] != 0 || SidBytes[6] != 0)
        return false;
    const uint8_t Auth = SidBytes[7];
    const uint8_t SubCnt = SidBytes[1];
    const uint32_t Sub0 = ReadLe<uint32_t>(SidBytes + 8);
    if (SubCnt == 1 && Auth == 5) {
        return Sub0 == 18u || Sub0 == 11u || Sub0 == 4u; // SY, AU, IU
    }
    if (SubCnt == 1 && Auth == 1) {
        return Sub0 == 0u; // WD (S-1-1-0)
    }
    if (SubCnt == 2 && Auth == 5 && AvailLen >= 16) {
        const uint32_t Sub1 = ReadLe<uint32_t>(SidBytes + 12);
        return Sub0 == 32u && Sub1 == 544u; // BA (S-1-5-32-544)
    }
    return false;
}

static ACCESS_MASK MapGenericAccessMask(ACCESS_MASK Access, const GENERIC_MAPPING* Map) {
    if (!Map) return Access;
    ACCESS_MASK Out = Access;
    if (Out & GENERIC_READ)    Out = (Out & ~GENERIC_READ) | Map->GenericRead;
    if (Out & GENERIC_WRITE)   Out = (Out & ~GENERIC_WRITE) | Map->GenericWrite;
    if (Out & GENERIC_EXECUTE) Out = (Out & ~GENERIC_EXECUTE) | Map->GenericExecute;
    if (Out & GENERIC_ALL)     Out = (Out & ~GENERIC_ALL) | Map->GenericAll;
    return Out;
}

BOOLEAN h_SeAccessCheck(PSECURITY_DESCRIPTOR SecurityDescriptor, PVOID SubjectSecurityContext, BOOLEAN SubjectContextLocked,
    ACCESS_MASK DesiredAccess, ACCESS_MASK PreviouslyGrantedAccess, PPRIVILEGE_SET* Privileges,
    PGENERIC_MAPPING GenericMapping, char AccessMode, PACCESS_MASK GrantedAccess, PNTSTATUS AccessStatus) {
    (void)SubjectSecurityContext; (void)SubjectContextLocked; (void)AccessMode;
    if (Privileges) {
        if (auto* HostPrivs = UcPtr(Privileges)) *HostPrivs = nullptr;
    }
    auto* HostGranted = GrantedAccess ? UcPtr(GrantedAccess) : nullptr;
    auto* HostSt = AccessStatus ? UcPtr(AccessStatus) : nullptr;
    auto Deny = [&](NTSTATUS St) -> BOOLEAN {
        if (HostGranted) *HostGranted = 0;
        if (HostSt) *HostSt = St;
        return FALSE;
    };
    auto Allow = [&](ACCESS_MASK Mask) -> BOOLEAN {
        if (HostGranted) *HostGranted = Mask;
        if (HostSt) *HostSt = STATUS_SUCCESS;
        return TRUE;
    };

    if (!SecurityDescriptor)
        return Deny((NTSTATUS)0xC0000022L); // STATUS_ACCESS_DENIED

    uint64_t SdVa = (uint64_t)SecurityDescriptor;
    const auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost(SdVa);
    if (!HostSd)
        return Deny((NTSTATUS)0xC0000022L);
    uint64_t MaxSdAvail = QueryMappedMaxBytesFromVa(SdVa);
    if (MaxSdAvail < 20 || HostSd[0] != SECURITY_DESCRIPTOR_REVISION)
        return Deny((NTSTATUS)0xC0000022L);

    const GENERIC_MAPPING* HostMap = GenericMapping ? UcPtr(GenericMapping) : nullptr;
    const bool WantsMaxAllowed = (DesiredAccess & MAXIMUM_ALLOWED) != 0;
    const ACCESS_MASK ReqMask = MapGenericAccessMask(DesiredAccess & ~MAXIMUM_ALLOWED, HostMap);

    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    const uint8_t* DaclPtr = nullptr;
    ULONG DaclAvail = 0;
    if (Control & SE_DACL_PRESENT) {
        if (Control & SE_SELF_RELATIVE) {
            uint32_t DaclOff = ReadLe<uint32_t>(HostSd + 16);
            if (DaclOff != 0) {
                if (DaclOff < 20 || DaclOff >= MaxSdAvail)
                    return Deny((NTSTATUS)0xC0000022L);
                DaclPtr = HostSd + DaclOff;
                DaclAvail = (ULONG)(MaxSdAvail - DaclOff);
            }
        } else {
            if (MaxSdAvail < sizeof(SECURITY_DESCRIPTOR))
                return Deny((NTSTATUS)0xC0000022L);
            const auto* Abs = (const SECURITY_DESCRIPTOR*)HostSd;
            if (Abs->Dacl) {
                uint64_t DaclVa = (uint64_t)Abs->Dacl;
                DaclPtr = (const uint8_t*)UnicornMem::ResolveGuestToHost(DaclVa);
                if (!DaclPtr) return Deny((NTSTATUS)0xC0000022L);
                DaclAvail = (ULONG)QueryMappedMaxBytesFromVa(DaclVa);
            }
        }
    }

    // NULL DACL or no DACL present grants all requested access.
    if (!DaclPtr) {
        ACCESS_MASK FullMask = WantsMaxAllowed
            ? (PreviouslyGrantedAccess | (HostMap ? HostMap->GenericAll : 0x001FFFFFu))
            : (ReqMask | PreviouslyGrantedAccess);
        return Allow(FullMask);
    }

    ULONG DaclSize = 0;
    if (!ExtractValidAclBytes(DaclPtr, DaclAvail, DaclSize))
        return Deny((NTSTATUS)0xC0000022L);

    const auto* AclHdr = (const ACL*)DaclPtr;
    if (AclHdr->AceCount == 0) {
        return Deny((NTSTATUS)0xC0000022L);
    }

    ACCESS_MASK Remaining = ReqMask & ~PreviouslyGrantedAccess;
    ACCESS_MASK Granted = PreviouslyGrantedAccess;
    ACCESS_MASK Denied = 0;
    ULONG Off = sizeof(ACL);
    for (WORD I = 0; I < AclHdr->AceCount && Off + 4 <= DaclSize; ++I) {
        const auto* AceHdr = (const ACE_HEADER*)(DaclPtr + Off);
        if (AceHdr->AceSize < 8 || Off + AceHdr->AceSize > DaclSize) break;
        if ((AceHdr->AceFlags & INHERIT_ONLY_ACE) != 0) {
            Off += AceHdr->AceSize;
            continue;
        }
        if ((AceHdr->AceType == ACCESS_ALLOWED_ACE_TYPE || AceHdr->AceType == ACCESS_DENIED_ACE_TYPE) &&
            AceHdr->AceSize >= 12) {
            ACCESS_MASK AceMask = MapGenericAccessMask(*(const ACCESS_MASK*)(DaclPtr + Off + 4), HostMap);
            const uint8_t* SidPtr = DaclPtr + Off + 8;
            ULONG SidAvail = AceHdr->AceSize - 8;
            if (IsSystemTokenSubjectSid(SidPtr, SidAvail)) {
                if (AceHdr->AceType == ACCESS_DENIED_ACE_TYPE) {
                    if (WantsMaxAllowed) {
                        Denied |= (AceMask & ~Granted);
                    } else if ((Remaining & AceMask) != 0) {
                        return Deny((NTSTATUS)0xC0000022L);
                    }
                } else {
                    if (WantsMaxAllowed) {
                        Granted |= (AceMask & ~Denied);
                    } else {
                        ACCESS_MASK Match = Remaining & AceMask;
                        Granted |= Match;
                        Remaining &= ~Match;
                        if (Remaining == 0) break;
                    }
                }
            }
        }
        Off += AceHdr->AceSize;
    }

    if (WantsMaxAllowed) {
        return Granted ? Allow(Granted) : Deny((NTSTATUS)0xC0000022L);
    }
    if (Remaining != 0)
        return Deny((NTSTATUS)0xC0000022L);
    return Allow(Granted);
}

BOOLEAN h_SeTokenIsAdmin(PACCESS_TOKEN Token) {
    (void)Token;
    return TRUE;
}

BOOLEAN h_SeTokenIsRestricted(PACCESS_TOKEN Token) {
    (void)Token;
    return FALSE;
}

void h_SeCaptureSubjectContext(PVOID SubjectContext) {
    if (auto* HostCtx = (uint8_t*)UnicornMem::UcToHost((uint64_t)SubjectContext)) {
        memset(HostCtx, 0, 0x20);
    }
}

void h_SeLockSubjectContext(PVOID SubjectContext) { (void)SubjectContext; }
void h_SeUnlockSubjectContext(PVOID SubjectContext) { (void)SubjectContext; }
void h_SeReleaseSubjectContext(PVOID SubjectContext) { (void)SubjectContext; }
