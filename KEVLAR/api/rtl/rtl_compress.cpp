#include "include/common.h"
#include "rtl_misc.h"
#include <algorithm>
#include <cstring>
#include <vector>

namespace {

uc_engine* GetActiveEngineForRtlCompress() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

uint8_t* TryGetContiguousHostSpan(uint64_t GuestVa, size_t Len) {
    if (!GuestVa) return nullptr;
    if (Len == 0) return (uint8_t*)UnicornMem::ResolveGuestToHost(GuestVa);
    auto* BaseHost = (uint8_t*)UnicornMem::ResolveGuestToHost(GuestVa);
    if (!BaseHost) return nullptr;
    const uint64_t EndVa = GuestVa + Len - 1ULL;
    uint64_t CurPage = (GuestVa & ~0xFFFULL) + 0x1000ULL;
    const uint64_t LastPage = EndVa & ~0xFFFULL;
    while (CurPage <= LastPage) {
        auto* PageHost = (uint8_t*)UnicornMem::ResolveGuestToHost(CurPage);
        if (PageHost != BaseHost + (CurPage - GuestVa)) {
            return nullptr;
        }
        CurPage += 0x1000ULL;
    }
    return BaseHost;
}

bool ReadGuestSpan(uint64_t GuestVa, uint8_t* Dst, size_t Len) {
    if (Len == 0) return GuestVa != 0;
    if (!GuestVa || !Dst) return false;
    if (const uint8_t* Direct = TryGetContiguousHostSpan(GuestVa, Len)) {
        memcpy(Dst, Direct, Len);
        return true;
    }
    uc_engine* Uc = GetActiveEngineForRtlCompress();
    size_t Done = 0;
    while (Done < Len) {
        uint64_t CurVa = GuestVa + Done;
        size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        size_t Chunk = (std::min)(Len - Done, PageRem);
        if (const auto* HostP = (const uint8_t*)UnicornMem::ResolveGuestToHost(CurVa)) {
            memcpy(Dst + Done, HostP, Chunk);
        } else if (!Uc || uc_mem_read(Uc, CurVa, Dst + Done, Chunk) != UC_ERR_OK) {
            return false;
        }
        Done += Chunk;
    }
    return true;
}

bool WriteGuestSpan(uint64_t GuestVa, const uint8_t* Src, size_t Len) {
    if (Len == 0) return GuestVa != 0;
    if (!GuestVa || !Src) return false;
    if (uint8_t* Direct = TryGetContiguousHostSpan(GuestVa, Len)) {
        memcpy(Direct, Src, Len);
        return true;
    }
    uc_engine* Uc = GetActiveEngineForRtlCompress();
    size_t Done = 0;
    while (Done < Len) {
        uint64_t CurVa = GuestVa + Done;
        size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        size_t Chunk = (std::min)(Len - Done, PageRem);
        bool Wrote = false;
        if (auto* HostP = (uint8_t*)UnicornMem::ResolveGuestToHost(CurVa)) {
            memcpy(HostP, Src + Done, Chunk);
            Wrote = true;
        }
        if (Uc && uc_mem_write(Uc, CurVa, Src + Done, Chunk) == UC_ERR_OK) {
            Wrote = true;
        }
        if (!Wrote) return false;
        Done += Chunk;
    }
    return true;
}

bool IsValidHostAclHeader(const uint8_t* HostAcl, ULONG MaxBytes = 0x10000u) {
    if (!HostAcl || MaxBytes < sizeof(ACL)) return false;
    const auto* A = (const ACL*)HostAcl;
    return A->AclRevision >= 2 && A->AclRevision <= 4 && A->AclSize >= sizeof(ACL) && A->AclSize <= MaxBytes;
}

bool IsValidHostSidHeader(const uint8_t* HostSid, ULONG MaxBytes = 0x10000u) {
    if (!HostSid || MaxBytes < 8) return false;
    if (HostSid[0] != SID_REVISION || HostSid[1] > SID_MAX_SUB_AUTHORITIES) return false;
    return (8u + 4u * (ULONG)HostSid[1]) <= MaxBytes;
}

ULONG ComputeSecurityDescriptorSubComponentsLength(const uint8_t* HostSd, uint16_t Control) {
    auto Align4 = [](ULONG V) -> ULONG { return (V + 3u) & ~3u; };
    ULONG Extra = 0;
    if (Control & SE_SELF_RELATIVE) {
        uint32_t OwnerOff = ReadLe<uint32_t>(HostSd + 4);
        uint32_t GroupOff = ReadLe<uint32_t>(HostSd + 8);
        uint32_t SaclOff  = ReadLe<uint32_t>(HostSd + 12);
        uint32_t DaclOff  = ReadLe<uint32_t>(HostSd + 16);
        if (OwnerOff && IsValidHostSidHeader(HostSd + OwnerOff)) Extra += Align4(h_RtlLengthRequiredSid((HostSd + OwnerOff)[1]));
        if (GroupOff && IsValidHostSidHeader(HostSd + GroupOff)) Extra += Align4(h_RtlLengthRequiredSid((HostSd + GroupOff)[1]));
        if ((Control & SE_SACL_PRESENT) && SaclOff && IsValidHostAclHeader(HostSd + SaclOff)) Extra += Align4(((const ACL*)(HostSd + SaclOff))->AclSize);
        if ((Control & SE_DACL_PRESENT) && DaclOff && IsValidHostAclHeader(HostSd + DaclOff)) Extra += Align4(((const ACL*)(HostSd + DaclOff))->AclSize);
        return Extra;
    }
    const auto* AbsSd = (const SECURITY_DESCRIPTOR*)HostSd;
    if (AbsSd->Owner) Extra += Align4(h_RtlLengthSid(AbsSd->Owner));
    if (AbsSd->Group) Extra += Align4(h_RtlLengthSid(AbsSd->Group));
    if ((Control & SE_SACL_PRESENT) && AbsSd->Sacl) {
        if (auto* H = (const ACL*)UnicornMem::ResolveGuestToHost((uint64_t)AbsSd->Sacl)) Extra += Align4(H->AclSize);
    }
    if ((Control & SE_DACL_PRESENT) && AbsSd->Dacl) {
        if (auto* H = (const ACL*)UnicornMem::ResolveGuestToHost((uint64_t)AbsSd->Dacl)) Extra += Align4(H->AclSize);
    }
    return Extra;
}

} // namespace

BOOLEAN h_RtlValidSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor) {
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    if (!HostSd || HostSd[0] != SECURITY_DESCRIPTOR_REVISION) return FALSE;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    if (Control & SE_SELF_RELATIVE) {
        uint32_t OwnerOff = ReadLe<uint32_t>(HostSd + 4);
        uint32_t GroupOff = ReadLe<uint32_t>(HostSd + 8);
        uint32_t SaclOff  = ReadLe<uint32_t>(HostSd + 12);
        uint32_t DaclOff  = ReadLe<uint32_t>(HostSd + 16);
        if (OwnerOff && (OwnerOff < 20 || !IsValidHostSidHeader(HostSd + OwnerOff))) return FALSE;
        if (GroupOff && (GroupOff < 20 || !IsValidHostSidHeader(HostSd + GroupOff))) return FALSE;
        if ((Control & SE_SACL_PRESENT) && SaclOff && (SaclOff < 20 || !IsValidHostAclHeader(HostSd + SaclOff))) return FALSE;
        if ((Control & SE_DACL_PRESENT) && DaclOff && (DaclOff < 20 || !IsValidHostAclHeader(HostSd + DaclOff))) return FALSE;
        return TRUE;
    }
    const auto* Abs = (const SECURITY_DESCRIPTOR*)HostSd;
    if (Abs->Owner && !h_RtlValidSid(Abs->Owner)) return FALSE;
    if (Abs->Group && !h_RtlValidSid(Abs->Group)) return FALSE;
    if ((Control & SE_SACL_PRESENT) && Abs->Sacl && !IsValidHostAclHeader((const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)Abs->Sacl))) return FALSE;
    if ((Control & SE_DACL_PRESENT) && Abs->Dacl && !IsValidHostAclHeader((const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)Abs->Dacl))) return FALSE;
    return TRUE;
}

BOOLEAN h_RtlValidRelativeSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptorInput, ULONG SecurityDescriptorLength, SECURITY_INFORMATION RequiredInformation) {
    if (SecurityDescriptorLength < 20) return FALSE;
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptorInput);
    if (!HostSd || HostSd[0] != SECURITY_DESCRIPTOR_REVISION) return FALSE;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    if (!(Control & SE_SELF_RELATIVE)) return FALSE;

    uint32_t OwnerOff = ReadLe<uint32_t>(HostSd + 4);
    uint32_t GroupOff = ReadLe<uint32_t>(HostSd + 8);
    uint32_t SaclOff  = ReadLe<uint32_t>(HostSd + 12);
    uint32_t DaclOff  = ReadLe<uint32_t>(HostSd + 16);

    if ((RequiredInformation & OWNER_SECURITY_INFORMATION) && OwnerOff == 0) return FALSE;
    if ((RequiredInformation & GROUP_SECURITY_INFORMATION) && GroupOff == 0) return FALSE;
    if (OwnerOff && (OwnerOff < 20 || OwnerOff >= SecurityDescriptorLength || !IsValidHostSidHeader(HostSd + OwnerOff, SecurityDescriptorLength - OwnerOff)))
        return FALSE;
    if (GroupOff && (GroupOff < 20 || GroupOff >= SecurityDescriptorLength || !IsValidHostSidHeader(HostSd + GroupOff, SecurityDescriptorLength - GroupOff)))
        return FALSE;
    if ((Control & SE_SACL_PRESENT) && SaclOff) {
        if (SaclOff < 20 || SaclOff >= SecurityDescriptorLength || !IsValidHostAclHeader(HostSd + SaclOff, SecurityDescriptorLength - SaclOff))
            return FALSE;
    } else if (SaclOff != 0 && !(Control & SE_SACL_PRESENT)) {
        return FALSE;
    }
    if ((Control & SE_DACL_PRESENT) && DaclOff) {
        if (DaclOff < 20 || DaclOff >= SecurityDescriptorLength || !IsValidHostAclHeader(HostSd + DaclOff, SecurityDescriptorLength - DaclOff))
            return FALSE;
    } else if (DaclOff != 0 && !(Control & SE_DACL_PRESENT)) {
        return FALSE;
    }
    return TRUE;
}

ULONG h_RtlLengthSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor) {
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    if (!HostSd) return 0;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    ULONG HdrLen = (Control & SE_SELF_RELATIVE) ? 20u : (ULONG)sizeof(SECURITY_DESCRIPTOR);
    return HdrLen + ComputeSecurityDescriptorSubComponentsLength(HostSd, Control);
}

NTSTATUS h_RtlGetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PBOOLEAN DaclPresent, PACL* Dacl, PBOOLEAN DaclDefaulted) {
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    auto* HostPres = DaclPresent ? UcPtr(DaclPresent) : nullptr;
    auto* HostDacl = Dacl ? UcPtr(Dacl) : nullptr;
    auto* HostDef = DaclDefaulted ? UcPtr(DaclDefaulted) : nullptr;
    if (!HostSd || !HostPres || !HostDacl || !HostDef || HostSd[0] != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_INVALID_SECURITY_DESCR;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    *HostPres = (Control & SE_DACL_PRESENT) ? TRUE : FALSE;
    *HostDef  = (Control & SE_DACL_DEFAULTED) ? TRUE : FALSE;
    if (!*HostPres) {
        *HostDacl = nullptr;
        return STATUS_SUCCESS;
    }
    if (Control & SE_SELF_RELATIVE) {
        uint32_t Off = ReadLe<uint32_t>(HostSd + 16);
        *HostDacl = Off ? (PACL)((uint64_t)SecurityDescriptor + Off) : nullptr;
    } else {
        *HostDacl = ((const SECURITY_DESCRIPTOR*)HostSd)->Dacl;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlGetSaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PBOOLEAN SaclPresent, PACL* Sacl, PBOOLEAN SaclDefaulted) {
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    auto* HostPres = SaclPresent ? UcPtr(SaclPresent) : nullptr;
    auto* HostSacl = Sacl ? UcPtr(Sacl) : nullptr;
    auto* HostDef = SaclDefaulted ? UcPtr(SaclDefaulted) : nullptr;
    if (!HostSd || !HostPres || !HostSacl || !HostDef || HostSd[0] != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_INVALID_SECURITY_DESCR;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    *HostPres = (Control & SE_SACL_PRESENT) ? TRUE : FALSE;
    *HostDef  = (Control & SE_SACL_DEFAULTED) ? TRUE : FALSE;
    if (!*HostPres) {
        *HostSacl = nullptr;
        return STATUS_SUCCESS;
    }
    if (Control & SE_SELF_RELATIVE) {
        uint32_t Off = ReadLe<uint32_t>(HostSd + 12);
        *HostSacl = Off ? (PACL)((uint64_t)SecurityDescriptor + Off) : nullptr;
    } else {
        *HostSacl = ((const SECURITY_DESCRIPTOR*)HostSd)->Sacl;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlGetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID* Owner, PBOOLEAN OwnerDefaulted) {
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    auto* HostOwner = Owner ? UcPtr(Owner) : nullptr;
    auto* HostDef = OwnerDefaulted ? UcPtr(OwnerDefaulted) : nullptr;
    if (!HostSd || !HostOwner || !HostDef || HostSd[0] != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_INVALID_SECURITY_DESCR;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    *HostDef = (Control & SE_OWNER_DEFAULTED) ? TRUE : FALSE;
    if (Control & SE_SELF_RELATIVE) {
        uint32_t Off = ReadLe<uint32_t>(HostSd + 4);
        *HostOwner = Off ? (PSID)((uint64_t)SecurityDescriptor + Off) : nullptr;
    } else {
        *HostOwner = ((const SECURITY_DESCRIPTOR*)HostSd)->Owner;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlGetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID* Group, PBOOLEAN GroupDefaulted) {
    auto* HostSd = (const uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    auto* HostGroup = Group ? UcPtr(Group) : nullptr;
    auto* HostDef = GroupDefaulted ? UcPtr(GroupDefaulted) : nullptr;
    if (!HostSd || !HostGroup || !HostDef || HostSd[0] != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_INVALID_SECURITY_DESCR;
    uint16_t Control = ReadLe<uint16_t>(HostSd + 2);
    *HostDef = (Control & SE_GROUP_DEFAULTED) ? TRUE : FALSE;
    if (Control & SE_SELF_RELATIVE) {
        uint32_t Off = ReadLe<uint32_t>(HostSd + 8);
        *HostGroup = Off ? (PSID)((uint64_t)SecurityDescriptor + Off) : nullptr;
    } else {
        *HostGroup = ((const SECURITY_DESCRIPTOR*)HostSd)->Group;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlAbsoluteToSelfRelativeSD(PSECURITY_DESCRIPTOR AbsoluteSecurityDescriptor, PSECURITY_DESCRIPTOR SelfRelativeSecurityDescriptor, PULONG BufferLength) {
    auto* AbsHost = (const SECURITY_DESCRIPTOR*)UnicornMem::ResolveGuestToHost((uint64_t)AbsoluteSecurityDescriptor);
    auto* HostLen = BufferLength ? UcPtr(BufferLength) : nullptr;
    if (!AbsHost || !HostLen || AbsHost->Revision != SECURITY_DESCRIPTOR_REVISION)
        return STATUS_INVALID_SECURITY_DESCR;
    if (AbsHost->Control & SE_SELF_RELATIVE)
        return STATUS_BAD_DESCRIPTOR_FORMAT;

    ULONG Req = 20u + ComputeSecurityDescriptorSubComponentsLength((const uint8_t*)AbsHost, AbsHost->Control);
    if (*HostLen < Req || !SelfRelativeSecurityDescriptor) {
        *HostLen = Req;
        return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL
    }
    auto* Out = (uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)SelfRelativeSecurityDescriptor);
    if (!Out) return STATUS_INVALID_PARAMETER;
    memset(Out, 0, Req);
    Out[0] = AbsHost->Revision;
    Out[1] = AbsHost->Sbz1;
    WriteLe<uint16_t>(Out + 2, static_cast<uint16_t>((uint16_t)(AbsHost->Control | SE_SELF_RELATIVE)));

    ULONG Cursor = 20;
    if (AbsHost->Owner) {
        ULONG Sz = h_RtlLengthSid(AbsHost->Owner);
        if (auto* H = UnicornMem::ResolveGuestToHost((uint64_t)AbsHost->Owner)) {
            WriteLe<uint32_t>(Out + 4, static_cast<uint32_t>(Cursor));
            memcpy(Out + Cursor, H, Sz);
            Cursor += Sz;
        }
    }
    if (AbsHost->Group) {
        ULONG Sz = h_RtlLengthSid(AbsHost->Group);
        if (auto* H = UnicornMem::ResolveGuestToHost((uint64_t)AbsHost->Group)) {
            WriteLe<uint32_t>(Out + 8, static_cast<uint32_t>(Cursor));
            memcpy(Out + Cursor, H, Sz);
            Cursor += Sz;
        }
    }
    if ((AbsHost->Control & SE_SACL_PRESENT) && AbsHost->Sacl) {
        if (auto* H = (const ACL*)UnicornMem::ResolveGuestToHost((uint64_t)AbsHost->Sacl)) {
            WriteLe<uint32_t>(Out + 12, static_cast<uint32_t>(Cursor));
            memcpy(Out + Cursor, H, H->AclSize);
            Cursor += H->AclSize;
        }
    }
    if ((AbsHost->Control & SE_DACL_PRESENT) && AbsHost->Dacl) {
        if (auto* H = (const ACL*)UnicornMem::ResolveGuestToHost((uint64_t)AbsHost->Dacl)) {
            WriteLe<uint32_t>(Out + 16, static_cast<uint32_t>(Cursor));
            memcpy(Out + Cursor, H, H->AclSize);
            Cursor += H->AclSize;
        }
    }
    *HostLen = Cursor;
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlGetCompressionWorkSpaceSize(USHORT CompressionFormatAndEngine, PULONG CompressBufferWorkSpaceSize, PULONG CompressFragmentWorkSpaceSize) {
    auto* HostBufWs = CompressBufferWorkSpaceSize ? UcPtr(CompressBufferWorkSpaceSize) : nullptr;
    auto* HostFragWs = CompressFragmentWorkSpaceSize ? UcPtr(CompressFragmentWorkSpaceSize) : nullptr;
    if ((CompressBufferWorkSpaceSize && !HostBufWs) || (CompressFragmentWorkSpaceSize && !HostFragWs))
        return STATUS_INVALID_PARAMETER;
    ULONG LocalBufWs = 0, LocalFragWs = 0;
    NTSTATUS St = (NTSTATUS)__NtRoutine("RtlGetCompressionWorkSpaceSize",
        CompressionFormatAndEngine,
        HostBufWs ? &LocalBufWs : nullptr,
        HostFragWs ? &LocalFragWs : nullptr);
    if (St >= 0) {
        if (HostBufWs) *HostBufWs = LocalBufWs;
        if (HostFragWs) *HostFragWs = LocalFragWs;
    }
    return St;
}

NTSTATUS h_RtlCompressBuffer(USHORT CompressionFormatAndEngine, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize, ULONG UncompressedChunkSize, PULONG FinalCompressedSize, PVOID WorkSpace) {
    auto* HostFinal = FinalCompressedSize ? UcPtr(FinalCompressedSize) : nullptr;
    if (!UncompressedBuffer || !CompressedBuffer || !HostFinal || !WorkSpace)
        return STATUS_INVALID_PARAMETER;
    if (UncompressedBufferSize > 0x04000000u || CompressedBufferSize > 0x04000000u)
        return STATUS_INVALID_PARAMETER;

    ULONG BufWsSize = 0, FragWsSize = 0;
    NTSTATUS WsSt = (NTSTATUS)__NtRoutine("RtlGetCompressionWorkSpaceSize", CompressionFormatAndEngine, &BufWsSize, &FragWsSize);
    if (WsSt < 0) return WsSt;

    uint8_t* DirectIn = TryGetContiguousHostSpan((uint64_t)UncompressedBuffer, UncompressedBufferSize);
    uint8_t* DirectOut = TryGetContiguousHostSpan((uint64_t)CompressedBuffer, CompressedBufferSize);
    uint8_t* DirectWs = (BufWsSize > 0) ? TryGetContiguousHostSpan((uint64_t)WorkSpace, BufWsSize) : (uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)WorkSpace);
    if (!DirectWs && !UnicornMem::ResolveGuestToHost((uint64_t)WorkSpace))
        return (NTSTATUS)0xC0000005L;

    std::vector<uint8_t> InCopy, OutCopy, WsCopy;
    uint8_t* InPtr = DirectIn;
    if (!InPtr) {
        InCopy.resize(UncompressedBufferSize ? UncompressedBufferSize : 1u);
        if (!ReadGuestSpan((uint64_t)UncompressedBuffer, InCopy.data(), UncompressedBufferSize))
            return (NTSTATUS)0xC0000005L;
        InPtr = InCopy.data();
    }
    uint8_t* OutPtr = DirectOut;
    if (!OutPtr) {
        std::vector<uint8_t> Probe(1);
        if (CompressedBufferSize > 0 && !ReadGuestSpan((uint64_t)CompressedBuffer, Probe.data(), 1))
            return (NTSTATUS)0xC0000005L;
        OutCopy.resize(CompressedBufferSize ? CompressedBufferSize : 1u, 0);
        OutPtr = OutCopy.data();
    }
    uint8_t* WsPtr = DirectWs;
    if (!WsPtr) {
        WsCopy.resize(BufWsSize ? BufWsSize : 16u, 0);
        WsPtr = WsCopy.data();
    }

    ULONG FinalSz = 0;
    NTSTATUS St = (NTSTATUS)__NtRoutine("RtlCompressBuffer",
        CompressionFormatAndEngine, InPtr, UncompressedBufferSize,
        OutPtr, CompressedBufferSize, UncompressedChunkSize, &FinalSz, WsPtr);
    *HostFinal = FinalSz;
    if (St >= 0 && !DirectOut && FinalSz > 0 && FinalSz <= CompressedBufferSize) {
        if (!WriteGuestSpan((uint64_t)CompressedBuffer, OutPtr, FinalSz))
            return (NTSTATUS)0xC0000005L;
    }
    return St;
}

static NTSTATUS DecompressBufferImpl(const char* RoutineName, USHORT CompressionFormat,
    PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize,
    ULONG UncompressedChunkSize, bool HasChunkArg,
    PULONG FinalUncompressedSize, PVOID WorkSpace, bool RequireWorkSpace)
{
    auto* HostFinal = FinalUncompressedSize ? UcPtr(FinalUncompressedSize) : nullptr;
    if (!UncompressedBuffer || !CompressedBuffer || !HostFinal || (RequireWorkSpace && !WorkSpace))
        return STATUS_INVALID_PARAMETER;
    if (UncompressedBufferSize > 0x04000000u || CompressedBufferSize > 0x04000000u)
        return STATUS_INVALID_PARAMETER;

    ULONG FragWsSize = 0;
    if (RequireWorkSpace) {
        ULONG DummyBufWs = 0;
        NTSTATUS WsSt = (NTSTATUS)__NtRoutine("RtlGetCompressionWorkSpaceSize", CompressionFormat, &DummyBufWs, &FragWsSize);
        if (WsSt < 0) return WsSt;
    }

    uint8_t* DirectOut = TryGetContiguousHostSpan((uint64_t)UncompressedBuffer, UncompressedBufferSize);
    uint8_t* DirectIn = TryGetContiguousHostSpan((uint64_t)CompressedBuffer, CompressedBufferSize);
    uint8_t* DirectWs = nullptr;
    if (RequireWorkSpace) {
        DirectWs = (FragWsSize > 0) ? TryGetContiguousHostSpan((uint64_t)WorkSpace, FragWsSize) : (uint8_t*)UnicornMem::ResolveGuestToHost((uint64_t)WorkSpace);
        if (!DirectWs && !UnicornMem::ResolveGuestToHost((uint64_t)WorkSpace))
            return (NTSTATUS)0xC0000005L;
    }

    std::vector<uint8_t> InCopy, OutCopy, WsCopy;
    uint8_t* InPtr = DirectIn;
    if (!InPtr) {
        InCopy.resize(CompressedBufferSize ? CompressedBufferSize : 1u);
        if (!ReadGuestSpan((uint64_t)CompressedBuffer, InCopy.data(), CompressedBufferSize))
            return (NTSTATUS)0xC0000005L;
        InPtr = InCopy.data();
    }
    uint8_t* OutPtr = DirectOut;
    if (!OutPtr) {
        uint8_t Probe = 0;
        if (UncompressedBufferSize > 0 && !ReadGuestSpan((uint64_t)UncompressedBuffer, &Probe, 1))
            return (NTSTATUS)0xC0000005L;
        OutCopy.resize(UncompressedBufferSize ? UncompressedBufferSize : 1u, 0);
        OutPtr = OutCopy.data();
    }
    uint8_t* WsPtr = DirectWs;
    if (RequireWorkSpace && !WsPtr) {
        WsCopy.resize(FragWsSize ? FragWsSize : 16u, 0);
        WsPtr = WsCopy.data();
    }

    ULONG FinalSz = 0;
    NTSTATUS St = STATUS_INVALID_PARAMETER;
    if (!RequireWorkSpace) {
        St = (NTSTATUS)__NtRoutine(RoutineName, CompressionFormat, OutPtr, UncompressedBufferSize, InPtr, CompressedBufferSize, &FinalSz);
    } else if (HasChunkArg) {
        if (GetProcAddress(GetModuleHandleA("ntdll.dll"), RoutineName)) {
            St = (NTSTATUS)__NtRoutine(RoutineName, CompressionFormat, OutPtr, UncompressedBufferSize, InPtr, CompressedBufferSize, UncompressedChunkSize, &FinalSz, WsPtr);
        } else {
            St = (NTSTATUS)__NtRoutine("RtlDecompressBufferEx", CompressionFormat, OutPtr, UncompressedBufferSize, InPtr, CompressedBufferSize, &FinalSz, WsPtr);
        }
    } else {
        St = (NTSTATUS)__NtRoutine(RoutineName, CompressionFormat, OutPtr, UncompressedBufferSize, InPtr, CompressedBufferSize, &FinalSz, WsPtr);
    }

    *HostFinal = FinalSz;
    if (!DirectOut && FinalSz > 0) {
        ULONG CopyLen = (FinalSz <= UncompressedBufferSize) ? FinalSz : UncompressedBufferSize;
        if (CopyLen > 0 && !WriteGuestSpan((uint64_t)UncompressedBuffer, OutPtr, CopyLen))
            return (NTSTATUS)0xC0000005L;
    }
    return St;
}

NTSTATUS h_RtlDecompressBuffer(USHORT CompressionFormat, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize, PULONG FinalUncompressedSize) {
    return DecompressBufferImpl("RtlDecompressBuffer", CompressionFormat,
        UncompressedBuffer, UncompressedBufferSize, CompressedBuffer, CompressedBufferSize,
        4096u, false, FinalUncompressedSize, nullptr, false);
}

NTSTATUS h_RtlDecompressBufferEx(USHORT CompressionFormat, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize, PULONG FinalUncompressedSize, PVOID WorkSpace) {
    return DecompressBufferImpl("RtlDecompressBufferEx", CompressionFormat,
        UncompressedBuffer, UncompressedBufferSize, CompressedBuffer, CompressedBufferSize,
        4096u, false, FinalUncompressedSize, WorkSpace, true);
}

NTSTATUS h_RtlDecompressBufferEx2(USHORT CompressionFormat, PUCHAR UncompressedBuffer, ULONG UncompressedBufferSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize, ULONG UncompressedChunkSize, PULONG FinalUncompressedSize, PVOID WorkSpace) {
    return DecompressBufferImpl("RtlDecompressBufferEx2", CompressionFormat,
        UncompressedBuffer, UncompressedBufferSize, CompressedBuffer, CompressedBufferSize,
        UncompressedChunkSize, true, FinalUncompressedSize, WorkSpace, true);
}

NTSTATUS h_RtlDecompressFragment(USHORT CompressionFormat, PUCHAR UncompressedFragment, ULONG UncompressedFragmentSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize, ULONG FragmentOffset, PULONG FinalUncompressedSize, PVOID WorkSpace) {
    auto* HostFinal = FinalUncompressedSize ? UcPtr(FinalUncompressedSize) : nullptr;
    if (!UncompressedFragment || !CompressedBuffer || !HostFinal || !WorkSpace)
        return STATUS_INVALID_PARAMETER;
    if (UncompressedFragmentSize > 0x04000000u || CompressedBufferSize > 0x04000000u)
        return STATUS_INVALID_PARAMETER;

    ULONG DummyBufWs = 0, FragWsSize = 0;
    NTSTATUS WsSt = (NTSTATUS)__NtRoutine("RtlGetCompressionWorkSpaceSize", CompressionFormat, &DummyBufWs, &FragWsSize);
    if (WsSt < 0) return WsSt;
    if (!UnicornMem::ResolveGuestToHost((uint64_t)WorkSpace))
        return (NTSTATUS)0xC0000005L;

    std::vector<uint8_t> InCopy(CompressedBufferSize ? CompressedBufferSize : 1u);
    if (!ReadGuestSpan((uint64_t)CompressedBuffer, InCopy.data(), CompressedBufferSize))
        return (NTSTATUS)0xC0000005L;
    uint8_t Probe = 0;
    if (UncompressedFragmentSize > 0 && !ReadGuestSpan((uint64_t)UncompressedFragment, &Probe, 1))
        return (NTSTATUS)0xC0000005L;
    std::vector<uint8_t> OutCopy(UncompressedFragmentSize ? UncompressedFragmentSize : 1u, 0);
    std::vector<uint8_t> WsCopy(FragWsSize ? FragWsSize : 16u, 0);

    ULONG FinalSz = 0;
    NTSTATUS St = (NTSTATUS)__NtRoutine("RtlDecompressFragment",
        CompressionFormat, OutCopy.data(), UncompressedFragmentSize,
        InCopy.data(), CompressedBufferSize, FragmentOffset, &FinalSz, WsCopy.data());
    *HostFinal = FinalSz;
    if (FinalSz > 0) {
        ULONG CopyLen = (FinalSz <= UncompressedFragmentSize) ? FinalSz : UncompressedFragmentSize;
        if (CopyLen > 0 && !WriteGuestSpan((uint64_t)UncompressedFragment, OutCopy.data(), CopyLen))
            return (NTSTATUS)0xC0000005L;
    }
    return St;
}

NTSTATUS h_RtlDecompressFragmentEx(USHORT CompressionFormat, PUCHAR UncompressedFragment, ULONG UncompressedFragmentSize,
    PUCHAR CompressedBuffer, ULONG CompressedBufferSize, ULONG FragmentOffset, ULONG UncompressedChunkSize, PULONG FinalUncompressedSize, PVOID WorkSpace) {
    (void)UncompressedChunkSize;
    return h_RtlDecompressFragment(CompressionFormat, UncompressedFragment, UncompressedFragmentSize,
        CompressedBuffer, CompressedBufferSize, FragmentOffset, FinalUncompressedSize, WorkSpace);
}
