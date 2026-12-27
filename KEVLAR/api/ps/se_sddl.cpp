#include "include/common.h"
#include "api/ps/se_sddl.h"
#include <cwctype>
#include <cstring>

namespace {

constexpr uint16_t kSeDaclPresent          = 0x0004u;
constexpr uint16_t kSeSaclPresent          = 0x0010u;
constexpr uint16_t kSeDaclAutoInheritReq   = 0x0100u;
constexpr uint16_t kSeSaclAutoInheritReq   = 0x0200u;
constexpr uint16_t kSeDaclAutoInherited    = 0x0400u;
constexpr uint16_t kSeSaclAutoInherited    = 0x0800u;
constexpr uint16_t kSeDaclProtected        = 0x1000u;
constexpr uint16_t kSeSaclProtected        = 0x2000u;
constexpr uint16_t kSeSelfRelative         = 0x8000u;

constexpr uint8_t kAceTypeAccessAllowed       = 0x00u;
constexpr uint8_t kAceTypeAccessDenied        = 0x01u;
constexpr uint8_t kAceTypeSystemAudit         = 0x02u;
constexpr uint8_t kAceTypeAccessAllowedObject = 0x05u;
constexpr uint8_t kAceTypeAccessDeniedObject  = 0x06u;
constexpr uint8_t kAceTypeSystemMandatoryLabel = 0x11u;

constexpr uint32_t kAceObjectTypePresent          = 0x00000001u;
constexpr uint32_t kAceInheritedObjectTypePresent = 0x00000002u;

uc_engine* GetActiveEngine() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

std::wstring ToUpperAscii(const std::wstring& In) {
    std::wstring Out;
    Out.reserve(In.size());
    for (wchar_t Ch : In) {
        if (Ch >= L'a' && Ch <= L'z') Out.push_back((wchar_t)(Ch - L'a' + L'A'));
        else Out.push_back(Ch);
    }
    return Out;
}

void SkipSpaces(const std::wstring& S, size_t& Pos) {
    while (Pos < S.size() && (S[Pos] == L' ' || S[Pos] == L'\t' || S[Pos] == L'\r' || S[Pos] == L'\n')) {
        ++Pos;
    }
}

bool ParseUint64Strict(const std::wstring& Token, uint64_t MaxVal, uint64_t& Out) {
    Out = 0;
    if (Token.empty()) return false;
    size_t Idx = 0;
    uint64_t Base = 10;
    if (Token.size() > 2 && Token[0] == L'0' && (Token[1] == L'x' || Token[1] == L'X')) {
        Base = 16;
        Idx = 2;
    }
    if (Idx >= Token.size()) return false;
    uint64_t Acc = 0;
    for (; Idx < Token.size(); ++Idx) {
        wchar_t Ch = Token[Idx];
        uint64_t Digit = 0;
        if (Ch >= L'0' && Ch <= L'9') {
            Digit = (uint64_t)(Ch - L'0');
        } else if (Base == 16 && Ch >= L'a' && Ch <= L'f') {
            Digit = (uint64_t)(10 + (Ch - L'a'));
        } else if (Base == 16 && Ch >= L'A' && Ch <= L'F') {
            Digit = (uint64_t)(10 + (Ch - L'A'));
        } else {
            return false;
        }
        if (Digit >= Base) return false;
        if (Acc > (MaxVal - Digit) / Base) return false;
        Acc = Acc * Base + Digit;
    }
    Out = Acc;
    return true;
}

bool ParseHexDigit(wchar_t Ch, uint8_t& Out) {
    if (Ch >= L'0' && Ch <= L'9') { Out = (uint8_t)(Ch - L'0'); return true; }
    if (Ch >= L'a' && Ch <= L'f') { Out = (uint8_t)(10 + (Ch - L'a')); return true; }
    if (Ch >= L'A' && Ch <= L'F') { Out = (uint8_t)(10 + (Ch - L'A')); return true; }
    return false;
}

bool ParseHexFixed(const std::wstring& S, size_t Pos, size_t Count, uint64_t& Out) {
    if (Pos + Count > S.size()) return false;
    uint64_t Val = 0;
    for (size_t I = 0; I < Count; ++I) {
        uint8_t D = 0;
        if (!ParseHexDigit(S[Pos + I], D)) return false;
        Val = (Val << 4) | D;
    }
    Out = Val;
    return true;
}

bool ParseGuidString(const std::wstring& Raw, GUID& Out) {
    Out = {};
    std::wstring S = Raw;
    if (S.size() == 38 && S.front() == L'{' && S.back() == L'}') {
        S = S.substr(1, 36);
    }
    if (S.size() != 36) return false;
    if (S[8] != L'-' || S[13] != L'-' || S[18] != L'-' || S[23] != L'-') return false;
    uint64_t D1 = 0, D2 = 0, D3 = 0, D4a = 0, D4b = 0;
    if (!ParseHexFixed(S, 0, 8, D1) ||
        !ParseHexFixed(S, 9, 4, D2) ||
        !ParseHexFixed(S, 14, 4, D3) ||
        !ParseHexFixed(S, 19, 4, D4a) ||
        !ParseHexFixed(S, 24, 12, D4b)) {
        return false;
    }
    Out.Data1 = (uint32_t)D1;
    Out.Data2 = (uint16_t)D2;
    Out.Data3 = (uint16_t)D3;
    Out.Data4[0] = (uint8_t)((D4a >> 8) & 0xFFu);
    Out.Data4[1] = (uint8_t)(D4a & 0xFFu);
    Out.Data4[2] = (uint8_t)((D4b >> 40) & 0xFFu);
    Out.Data4[3] = (uint8_t)((D4b >> 32) & 0xFFu);
    Out.Data4[4] = (uint8_t)((D4b >> 24) & 0xFFu);
    Out.Data4[5] = (uint8_t)((D4b >> 16) & 0xFFu);
    Out.Data4[6] = (uint8_t)((D4b >> 8) & 0xFFu);
    Out.Data4[7] = (uint8_t)(D4b & 0xFFu);
    return true;
}

bool ParseAceType(const std::wstring& Token, uint8_t& OutType) {
    const std::wstring U = ToUpperAscii(Token);
    if (U == L"A")  { OutType = kAceTypeAccessAllowed; return true; }
    if (U == L"D")  { OutType = kAceTypeAccessDenied; return true; }
    if (U == L"AU") { OutType = kAceTypeSystemAudit; return true; }
    if (U == L"OA") { OutType = kAceTypeAccessAllowedObject; return true; }
    if (U == L"OD") { OutType = kAceTypeAccessDeniedObject; return true; }
    if (U == L"ML") { OutType = kAceTypeSystemMandatoryLabel; return true; }
    return false;
}

bool ParseAceFlags(const std::wstring& Token, uint8_t& OutFlags) {
    OutFlags = 0;
    if (Token.empty()) return true;
    const std::wstring U = ToUpperAscii(Token);
    if ((U.size() % 2) != 0) return false;
    for (size_t I = 0; I < U.size(); I += 2) {
        const wchar_t C0 = U[I], C1 = U[I + 1];
        if (C0 == L'O' && C1 == L'I')      OutFlags |= 0x01u; // OBJECT_INHERIT_ACE
        else if (C0 == L'C' && C1 == L'I') OutFlags |= 0x02u; // CONTAINER_INHERIT_ACE
        else if (C0 == L'N' && C1 == L'P') OutFlags |= 0x04u; // NO_PROPAGATE_INHERIT_ACE
        else if (C0 == L'I' && C1 == L'O') OutFlags |= 0x08u; // INHERIT_ONLY_ACE
        else if (C0 == L'I' && C1 == L'D') OutFlags |= 0x10u; // INHERITED_ACE
        else if (C0 == L'S' && C1 == L'A') OutFlags |= 0x40u; // SUCCESSFUL_ACCESS_ACE_FLAG
        else if (C0 == L'F' && C1 == L'A') OutFlags |= 0x80u; // FAILED_ACCESS_ACE_FLAG
        else return false;
    }
    return true;
}

bool LookupRightToken(const wchar_t C0, const wchar_t C1, uint32_t& OutMask) {
    struct RightEntry { wchar_t A; wchar_t B; uint32_t Mask; };
    static constexpr RightEntry kRights[] = {
        { L'G', L'A', 0x10000000u }, // GENERIC_ALL
        { L'G', L'R', 0x80000000u }, // GENERIC_READ
        { L'G', L'W', 0x40000000u }, // GENERIC_WRITE
        { L'G', L'X', 0x20000000u }, // GENERIC_EXECUTE
        { L'F', L'A', 0x001F01FFu }, // FILE_ALL_ACCESS
        { L'F', L'R', 0x00120089u }, // FILE_GENERIC_READ
        { L'F', L'W', 0x00120116u }, // FILE_GENERIC_WRITE
        { L'F', L'X', 0x001200A0u }, // FILE_GENERIC_EXECUTE
        { L'R', L'C', 0x00020000u }, // READ_CONTROL
        { L'W', L'D', 0x00040000u }, // WRITE_DAC
        { L'W', L'O', 0x00080000u }, // WRITE_OWNER
        { L'S', L'D', 0x00010000u }, // DELETE
        { L'C', L'C', 0x00000001u }, // ADS_RIGHT_DS_CREATE_CHILD
        { L'D', L'C', 0x00000002u }, // ADS_RIGHT_DS_DELETE_CHILD
        { L'L', L'C', 0x00000004u }, // ADS_RIGHT_ACTRL_DS_LIST
        { L'S', L'W', 0x00000008u }, // ADS_RIGHT_DS_SELF
        { L'R', L'P', 0x00000010u }, // ADS_RIGHT_DS_READ_PROP
        { L'W', L'P', 0x00000020u }, // ADS_RIGHT_DS_WRITE_PROP
        { L'D', L'T', 0x00000040u }, // ADS_RIGHT_DS_DELETE_TREE
        { L'L', L'O', 0x00000080u }, // ADS_RIGHT_DS_LIST_OBJECT
        { L'C', L'R', 0x00000100u }, // ADS_RIGHT_DS_CONTROL_ACCESS
        { L'N', L'W', 0x00000001u }, // SYSTEM_MANDATORY_LABEL_NO_WRITE_UP
        { L'N', L'R', 0x00000002u }, // SYSTEM_MANDATORY_LABEL_NO_READ_UP
        { L'N', L'X', 0x00000004u }, // SYSTEM_MANDATORY_LABEL_NO_EXECUTE_UP
        { L'K', L'A', 0x000F003Fu }, // KEY_ALL_ACCESS
        { L'K', L'R', 0x00020019u }, // KEY_READ
        { L'K', L'W', 0x00020006u }, // KEY_WRITE
        { L'K', L'X', 0x00020019u }, // KEY_EXECUTE
    };
    for (const auto& E : kRights) {
        if (E.A == C0 && E.B == C1) {
            OutMask = E.Mask;
            return true;
        }
    }
    return false;
}

bool ParseAceRights(const std::wstring& Token, uint32_t& OutMask) {
    OutMask = 0;
    if (Token.empty()) return true;
    uint64_t Num = 0;
    if (ParseUint64Strict(Token, 0xFFFFFFFFULL, Num)) {
        OutMask = (uint32_t)Num;
        return true;
    }
    const std::wstring U = ToUpperAscii(Token);
    if ((U.size() % 2) != 0) return false;
    for (size_t I = 0; I < U.size(); I += 2) {
        uint32_t Bit = 0;
        if (!LookupRightToken(U[I], U[I + 1], Bit)) return false;
        OutMask |= Bit;
    }
    return true;
}

bool ParseAclControlFlags(const std::wstring& S, size_t& Pos, bool IsDacl, uint16_t& OutControl) {
    while (Pos < S.size() && S[Pos] != L'(') {
        if (S[Pos] == L' ' || S[Pos] == L'\t') { ++Pos; continue; }
        if (Pos + 1 < S.size() && S[Pos + 1] == L':') {
            break; // start of next section (e.g., D:P S:...)
        }
        if (Pos + 2 <= S.size()) {
            const wchar_t C0 = (wchar_t)std::towupper(S[Pos]);
            const wchar_t C1 = (wchar_t)std::towupper(S[Pos + 1]);
            if (C0 == L'A' && C1 == L'R') {
                OutControl |= IsDacl ? kSeDaclAutoInheritReq : kSeSaclAutoInheritReq;
                Pos += 2;
                continue;
            }
            if (C0 == L'A' && C1 == L'I') {
                OutControl |= IsDacl ? kSeDaclAutoInherited : kSeSaclAutoInherited;
                Pos += 2;
                continue;
            }
        }
        const wchar_t C0 = (wchar_t)std::towupper(S[Pos]);
        if (C0 == L'P') {
            OutControl |= IsDacl ? kSeDaclProtected : kSeSaclProtected;
            Pos += 1;
            continue;
        }
        return false;
    }
    return true;
}

bool ParseAclSection(const std::wstring& S, size_t& Pos, bool IsDacl, uint16_t& InOutControl,
    bool& OutHasAcl, std::vector<uint8_t>& OutAcl) {
    OutHasAcl = false;
    OutAcl.clear();
    InOutControl |= IsDacl ? kSeDaclPresent : kSeSaclPresent;

    const size_t FlagsStart = Pos;
    if (!ParseAclControlFlags(S, Pos, IsDacl, InOutControl)) {
        return false;
    }
    const bool HasFlags = (Pos > FlagsStart);
    SkipSpaces(S, Pos);

    std::vector<uint8_t> AceBytes;
    uint16_t AceCount = 0;
    uint8_t AclRevision = 2; // ACL_REVISION

    while (Pos < S.size() && S[Pos] == L'(') {
        size_t ClosePos = S.find(L')', Pos + 1);
        if (ClosePos == std::wstring::npos) return false;
        const std::wstring Body = S.substr(Pos + 1, ClosePos - Pos - 1);
        Pos = ClosePos + 1;
        SkipSpaces(S, Pos);

        std::wstring Fields[6];
        size_t FieldIdx = 0;
        size_t SegStart = 0;
        for (size_t I = 0; I <= Body.size(); ++I) {
            if (I == Body.size() || Body[I] == L';') {
                if (FieldIdx >= 6) return false; // more than 5 semicolons
                Fields[FieldIdx++] = Body.substr(SegStart, I - SegStart);
                SegStart = I + 1;
            }
        }
        if (FieldIdx != 6) return false; // must have exact 5 semicolons

        uint8_t AceType = 0;
        uint8_t AceFlags = 0;
        uint32_t Rights = 0;
        std::vector<uint8_t> Sid;
        if (!ParseAceType(Fields[0], AceType) ||
            !ParseAceFlags(Fields[1], AceFlags) ||
            !ParseAceRights(Fields[2], Rights) ||
            !SeSddl::ParseSidString(Fields[5], Sid)) {
            return false;
        }

        const bool IsObjectAce = (AceType == kAceTypeAccessAllowedObject || AceType == kAceTypeAccessDeniedObject);
        uint32_t ObjFlags = 0;
        GUID ObjGuid = {};
        GUID InheritGuid = {};
        if (IsObjectAce) {
            AclRevision = 4; // ACL_REVISION_DS
            if (!Fields[3].empty()) {
                if (!ParseGuidString(Fields[3], ObjGuid)) return false;
                ObjFlags |= kAceObjectTypePresent;
            }
            if (!Fields[4].empty()) {
                if (!ParseGuidString(Fields[4], InheritGuid)) return false;
                ObjFlags |= kAceInheritedObjectTypePresent;
            }
        } else {
            if (!Fields[3].empty() || !Fields[4].empty()) return false;
        }

        std::vector<uint8_t> Ace;
        Ace.reserve(4 + 4 + 4 + 32 + Sid.size());
        Ace.resize(8, 0);
        Ace[0] = AceType;
        Ace[1] = AceFlags;
        std::memcpy(Ace.data() + 4, &Rights, sizeof(Rights));
        if (IsObjectAce) {
            const size_t FlagOff = Ace.size();
            Ace.resize(FlagOff + 4, 0);
            std::memcpy(Ace.data() + FlagOff, &ObjFlags, sizeof(ObjFlags));
            if (ObjFlags & kAceObjectTypePresent) {
                const size_t GOff = Ace.size();
                Ace.resize(GOff + sizeof(GUID), 0);
                std::memcpy(Ace.data() + GOff, &ObjGuid, sizeof(GUID));
            }
            if (ObjFlags & kAceInheritedObjectTypePresent) {
                const size_t GOff = Ace.size();
                Ace.resize(GOff + sizeof(GUID), 0);
                std::memcpy(Ace.data() + GOff, &InheritGuid, sizeof(GUID));
            }
        }
        Ace.insert(Ace.end(), Sid.begin(), Sid.end());
        const uint32_t AlignedAceSize = SeSddl::Align4((uint32_t)Ace.size());
        if (AlignedAceSize > 0xFFFFu) return false;
        Ace.resize(AlignedAceSize, 0);
        const uint16_t AceSize16 = (uint16_t)AlignedAceSize;
        std::memcpy(Ace.data() + 2, &AceSize16, sizeof(AceSize16));

        if (AceCount == 0xFFFFu || sizeof(ACL) + AceBytes.size() + Ace.size() > 0xFFFFu) return false;
        AceBytes.insert(AceBytes.end(), Ace.begin(), Ace.end());
        ++AceCount;
    }

    // D: (no flags, no ACEs) => NULL DACL; D:P (flags, no ACEs) => empty 8-byte ACL
    if (AceCount == 0 && !HasFlags) {
        OutHasAcl = false;
        return true;
    }

    const uint32_t TotalAclSize = (uint32_t)(sizeof(ACL) + AceBytes.size());
    if (TotalAclSize > 0xFFFFu) return false;
    OutAcl.assign(TotalAclSize, 0);
    auto* Hdr = (ACL*)OutAcl.data();
    Hdr->AclRevision = AclRevision;
    Hdr->Sbz1 = 0;
    Hdr->AclSize = (uint16_t)TotalAclSize;
    Hdr->AceCount = AceCount;
    Hdr->Sbz2 = 0;
    if (!AceBytes.empty()) {
        std::memcpy(OutAcl.data() + sizeof(ACL), AceBytes.data(), AceBytes.size());
    }
    OutHasAcl = true;
    return true;
}

bool ParseSidSectionToken(const std::wstring& S, size_t& Pos, std::vector<uint8_t>& OutSid) {
    const size_t Start = Pos;
    while (Pos < S.size() && S[Pos] != L'(' && S[Pos] != L' ' && S[Pos] != L'\t' && S[Pos] != L'\r' && S[Pos] != L'\n') {
        if (Pos + 1 < S.size() && S[Pos + 1] == L':') break;
        ++Pos;
    }
    if (Pos == Start) return false;
    const std::wstring Token = S.substr(Start, Pos - Start);
    return SeSddl::ParseSidString(Token, OutSid);
}

void WriteOutParams(uc_engine* Uc, PSECURITY_DESCRIPTOR* SecurityDescriptor, PULONG SecurityDescriptorSize,
    uint64_t SdVa, uint32_t SdSize) {
    if (SecurityDescriptor) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptor, &SdVa, sizeof(SdVa));
    }
    if (SecurityDescriptorSize) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptorSize, &SdSize, sizeof(SdSize));
    }
}

NTSTATUS h_SeConvertStringSecurityDescriptorToSecurityDescriptor(
    const UNICODE_STRING* StringSecurityDescriptor,
    ULONG StringSDRevision,
    PSECURITY_DESCRIPTOR* SecurityDescriptor,
    PULONG SecurityDescriptorSize)
{
    uc_engine* Uc = GetActiveEngine();
    if (!StringSecurityDescriptor || !SecurityDescriptor) {
        if (SecurityDescriptor) {
            uint64_t Zero = 0;
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptor, &Zero, sizeof(Zero));
        }
        if (SecurityDescriptorSize) {
            uint32_t Zero = 0;
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)SecurityDescriptorSize, &Zero, sizeof(Zero));
        }
        return STATUS_INVALID_PARAMETER;
    }

    WriteOutParams(Uc, SecurityDescriptor, SecurityDescriptorSize, 0, 0);

    if (StringSDRevision != 1u) {
        return STATUS_UNKNOWN_REVISION;
    }

    std::wstring Sddl;
    if (!UnicornMem::ReadGuestUnicodeString(Uc, (uint64_t)StringSecurityDescriptor, Sddl, 32767) || Sddl.empty()) {
        return STATUS_INVALID_PARAMETER;
    }

    bool SeenO = false, SeenG = false, SeenD = false, SeenS = false;
    bool HasDacl = false, HasSacl = false;
    std::vector<uint8_t> OwnerSid, GroupSid, DaclBytes, SaclBytes;
    uint16_t Control = 0;

    size_t Pos = 0;
    SkipSpaces(Sddl, Pos);
    if (Pos >= Sddl.size()) {
        return STATUS_INVALID_PARAMETER;
    }

    while (Pos < Sddl.size()) {
        SkipSpaces(Sddl, Pos);
        if (Pos >= Sddl.size()) break;
        if (Pos + 1 >= Sddl.size() || Sddl[Pos + 1] != L':') {
            return STATUS_INVALID_PARAMETER;
        }
        const wchar_t Sec = (wchar_t)std::towupper(Sddl[Pos]);
        Pos += 2;
        if (Sec == L'O') {
            if (SeenO) return STATUS_INVALID_PARAMETER;
            SeenO = true;
            if (!ParseSidSectionToken(Sddl, Pos, OwnerSid)) return STATUS_INVALID_PARAMETER;
        } else if (Sec == L'G') {
            if (SeenG) return STATUS_INVALID_PARAMETER;
            SeenG = true;
            if (!ParseSidSectionToken(Sddl, Pos, GroupSid)) return STATUS_INVALID_PARAMETER;
        } else if (Sec == L'D') {
            if (SeenD) return STATUS_INVALID_PARAMETER;
            SeenD = true;
            if (!ParseAclSection(Sddl, Pos, true, Control, HasDacl, DaclBytes)) return STATUS_INVALID_PARAMETER;
        } else if (Sec == L'S') {
            if (SeenS) return STATUS_INVALID_PARAMETER;
            SeenS = true;
            if (!ParseAclSection(Sddl, Pos, false, Control, HasSacl, SaclBytes)) return STATUS_INVALID_PARAMETER;
        } else {
            return STATUS_INVALID_PARAMETER;
        }
    }

    uint32_t SdSize = 0;
    uint64_t SdVa = SeSddl::BuildSelfRelativeSd(
        Uc,
        Control,
        OwnerSid.empty() ? nullptr : OwnerSid.data(),
        (uint32_t)OwnerSid.size(),
        GroupSid.empty() ? nullptr : GroupSid.data(),
        (uint32_t)GroupSid.size(),
        (HasSacl && !SaclBytes.empty()) ? SaclBytes.data() : nullptr,
        (HasSacl && !SaclBytes.empty()) ? (uint32_t)SaclBytes.size() : 0u,
        (HasDacl && !DaclBytes.empty()) ? DaclBytes.data() : nullptr,
        (HasDacl && !DaclBytes.empty()) ? (uint32_t)DaclBytes.size() : 0u,
        SdSize,
        'dSeS');
    if (!SdVa) {
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES
    }

    WriteOutParams(Uc, SecurityDescriptor, SecurityDescriptorSize, SdVa, SdSize);
    return STATUS_SUCCESS;
}

} // namespace

namespace SeSddl {

uint32_t Align4(uint32_t Value) {
    return (Value + 3u) & ~3u;
}

bool ParseSidString(const std::wstring& Str, std::vector<uint8_t>& OutSid) {
    OutSid.clear();
    if (Str.empty()) return false;
    const std::wstring U = ToUpperAscii(Str);

    struct WellKnownSid { const wchar_t* Name; const wchar_t* Raw; };
    // DU uses an offline placeholder domain SID (S-1-5-21-0-0-0-513) because no AD/SAM domain SID exists in emulation.
    static constexpr WellKnownSid kWellKnown[] = {
        { L"SY", L"S-1-5-18" },
        { L"BA", L"S-1-5-32-544" },
        { L"AU", L"S-1-5-11" },
        { L"WD", L"S-1-1-0" },
        { L"IU", L"S-1-5-4" },
        { L"LS", L"S-1-5-19" },
        { L"NS", L"S-1-5-20" },
        { L"BU", L"S-1-5-32-545" },
        { L"BG", L"S-1-5-32-546" },
        { L"PU", L"S-1-5-32-547" },
        { L"AO", L"S-1-5-32-548" },
        { L"SO", L"S-1-5-32-549" },
        { L"PO", L"S-1-5-32-550" },
        { L"BO", L"S-1-5-32-551" },
        { L"CO", L"S-1-3-0" },
        { L"CG", L"S-1-3-1" },
        { L"AN", L"S-1-5-7" },
        { L"NU", L"S-1-5-2" },
        { L"DU", L"S-1-5-21-0-0-0-513" },
        { L"AC", L"S-1-15-2-1" },
        { L"RC", L"S-1-5-12" },
        { L"SU", L"S-1-5-6" },
        { L"LW", L"S-1-16-4096" },
        { L"ME", L"S-1-16-8192" },
        { L"HI", L"S-1-16-12288" },
        { L"SI", L"S-1-16-16384" },
    };

    std::wstring Resolved = U;
    if (U.size() == 2) {
        bool Matched = false;
        for (const auto& Entry : kWellKnown) {
            if (U == Entry.Name) {
                Resolved = Entry.Raw;
                Matched = true;
                break;
            }
        }
        if (!Matched) return false;
    }

    if (Resolved.size() < 5 || Resolved[0] != L'S' || Resolved[1] != L'-') return false;
    std::vector<std::wstring> Parts;
    size_t Start = 2;
    for (size_t I = 2; I <= Resolved.size(); ++I) {
        if (I == Resolved.size() || Resolved[I] == L'-') {
            if (I == Start) return false;
            Parts.push_back(Resolved.substr(Start, I - Start));
            Start = I + 1;
        }
    }
    if (Parts.size() < 2) return false; // need rev + auth
    const size_t SubCount = Parts.size() - 2;
    if (SubCount > 15) return false;

    uint64_t Rev = 0;
    if (!ParseUint64Strict(Parts[0], 0xFFULL, Rev) || Rev != 1u) return false;
    uint64_t Auth = 0;
    if (!ParseUint64Strict(Parts[1], 0xFFFFFFFFFFFFULL, Auth)) return false;

    std::vector<uint32_t> Subs;
    Subs.reserve(SubCount);
    for (size_t I = 0; I < SubCount; ++I) {
        uint64_t Sub = 0;
        if (!ParseUint64Strict(Parts[2 + I], 0xFFFFFFFFULL, Sub)) return false;
        Subs.push_back((uint32_t)Sub);
    }

    OutSid.assign(8u + 4u * SubCount, 0);
    OutSid[0] = 1u;
    OutSid[1] = (uint8_t)SubCount;
    for (int I = 5; I >= 0; --I) {
        OutSid[2 + I] = (uint8_t)(Auth & 0xFFu);
        Auth >>= 8;
    }
    for (size_t I = 0; I < SubCount; ++I) {
        std::memcpy(OutSid.data() + 8u + 4u * I, &Subs[I], sizeof(uint32_t));
    }
    return true;
}

uint64_t BuildSelfRelativeSd(
    uc_engine* Uc,
    uint16_t ControlFlags,
    const uint8_t* Owner,
    uint32_t OwnerLen,
    const uint8_t* Group,
    uint32_t GroupLen,
    const uint8_t* Sacl,
    uint32_t SaclLen,
    const uint8_t* Dacl,
    uint32_t DaclLen,
    uint32_t& OutSize,
    uint32_t PoolTag)
{
    OutSize = 0;
    if (!Uc) Uc = GetActiveEngine();
    if (!Uc) return 0;

    const uint32_t AlignedSacl  = Sacl && SaclLen   ? Align4(SaclLen)  : 0u;
    const uint32_t AlignedDacl  = Dacl && DaclLen   ? Align4(DaclLen)  : 0u;
    const uint32_t AlignedOwner = Owner && OwnerLen ? Align4(OwnerLen) : 0u;
    const uint32_t AlignedGroup = Group && GroupLen ? Align4(GroupLen) : 0u;
    const uint32_t TotalBytes = 20u + AlignedSacl + AlignedDacl + AlignedOwner + AlignedGroup;

    uint64_t SdVa = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, PoolTag);
    if (!SdVa) return 0;

    std::vector<uint8_t> Buf(TotalBytes, 0);
    Buf[0] = SECURITY_DESCRIPTOR_REVISION;
    Buf[1] = 0;
    const uint16_t FinalCtrl = (uint16_t)(ControlFlags | kSeSelfRelative);
    std::memcpy(Buf.data() + 2, &FinalCtrl, sizeof(FinalCtrl));

    uint32_t Cursor = 20u;
    if (Sacl && SaclLen) {
        std::memcpy(Buf.data() + 12, &Cursor, sizeof(Cursor));
        std::memcpy(Buf.data() + Cursor, Sacl, SaclLen);
        Cursor += AlignedSacl;
    }
    if (Dacl && DaclLen) {
        std::memcpy(Buf.data() + 16, &Cursor, sizeof(Cursor));
        std::memcpy(Buf.data() + Cursor, Dacl, DaclLen);
        Cursor += AlignedDacl;
    }
    if (Owner && OwnerLen) {
        std::memcpy(Buf.data() + 4, &Cursor, sizeof(Cursor));
        std::memcpy(Buf.data() + Cursor, Owner, OwnerLen);
        Cursor += AlignedOwner;
    }
    if (Group && GroupLen) {
        std::memcpy(Buf.data() + 8, &Cursor, sizeof(Cursor));
        std::memcpy(Buf.data() + Cursor, Group, GroupLen);
        Cursor += AlignedGroup;
    }

    if (!UnicornMem::WriteGuestBytes(Uc, SdVa, Buf.data(), Buf.size())) {
        UnicornMem::FreePool(Uc, SdVa);
        return 0;
    }
    OutSize = TotalBytes;
    return SdVa;
}

void RegisterExports() {
    Provider::AddFuncImpl(
        "SeConvertStringSecurityDescriptorToSecurityDescriptor",
        h_SeConvertStringSecurityDescriptorToSecurityDescriptor);
}

} // namespace SeSddl
