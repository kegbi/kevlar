#include "include/common.h"
#include "api/ps/ci_policy.h"
#include "host/config/mini_json.h"

#include <bcrypt.h>
#include <Logger/Logger.h>
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <mutex>
#include <sstream>

namespace CiPolicy {
namespace {

constexpr uint32_t kCalgSha256 = 0x800Cu;
constexpr uint32_t kPolicyInfoSize = sizeof(CiPolicyInfoRaw);
constexpr uint32_t kHeaderSize = sizeof(CiCertChainInfoHeaderRaw);
constexpr uint32_t kMemberSize = sizeof(CiCertChainMemberRaw);
constexpr uint64_t kMaxCertFileBytes = 256ULL * 1024ULL * 1024ULL;
constexpr uint32_t kWinCertTypePkcsSignedData = 2u;

// Leaf mutex: never held across guest memory I/O, pool alloc/free, or host file I/O.
std::mutex gPolicyMu;
bool gExtractHostPeCerts = true;
PolicyRuleSpec gDefaultRule;
std::vector<PolicyRuleSpec> gRules;

std::string ToLowerAscii(const std::string& In) {
    std::string Out = In;
    for (char& C : Out) C = (char)std::tolower((unsigned char)C);
    return Out;
}

std::wstring Utf8ToWide(const std::string& S) {
    if (S.empty()) return {};
    int Need = MultiByteToWideChar(CP_UTF8, 0, S.data(), (int)S.size(), nullptr, 0);
    if (Need <= 0) {
        std::wstring Fallback;
        Fallback.reserve(S.size());
        for (char C : S) Fallback.push_back((wchar_t)(unsigned char)C);
        return Fallback;
    }
    std::wstring W((size_t)Need, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, S.data(), (int)S.size(), &W[0], Need);
    return W;
}

std::string WideToUtf8(const std::wstring& W) {
    if (W.empty()) return {};
    int Need = WideCharToMultiByte(CP_UTF8, 0, W.data(), (int)W.size(), nullptr, 0, nullptr, nullptr);
    if (Need <= 0) {
        std::string Fallback;
        Fallback.reserve(W.size());
        for (wchar_t C : W) Fallback.push_back((C < 0x80) ? (char)C : '?');
        return Fallback;
    }
    std::string S((size_t)Need, '\0');
    WideCharToMultiByte(CP_UTF8, 0, W.data(), (int)W.size(), &S[0], Need, nullptr, nullptr);
    return S;
}

bool ParseHexBytesStrict(const std::string& In, std::vector<uint8_t>& Out) {
    Out.clear();
    std::string Clean;
    Clean.reserve(In.size());
    for (size_t I = 0; I < In.size(); ++I) {
        char C = In[I];
        if (C == ' ' || C == '\t' || C == ':' || C == '-' || C == '\r' || C == '\n') continue;
        if (C == '0' && I + 1 < In.size() && (In[I + 1] == 'x' || In[I + 1] == 'X') && Clean.empty()) {
            ++I;
            continue;
        }
        if (!std::isxdigit((unsigned char)C)) return false;
        Clean.push_back(C);
    }
    if (Clean.size() % 2 != 0) return false;
    Out.reserve(Clean.size() / 2);
    for (size_t I = 0; I < Clean.size(); I += 2) {
        char Pair[3] = { Clean[I], Clean[I + 1], '\0' };
        Out.push_back((uint8_t)strtoul(Pair, nullptr, 16));
    }
    return true;
}

bool ComputeSha256(const uint8_t* Data, size_t Len, std::vector<uint8_t>& OutDigest) {
    OutDigest.assign(32u, 0u);
    BCRYPT_ALG_HANDLE Alg = nullptr;
    BCRYPT_HASH_HANDLE Hash = nullptr;
    bool Ok = false;
    if (BCryptOpenAlgorithmProvider(&Alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) >= 0) {
        if (BCryptCreateHash(Alg, &Hash, nullptr, 0, nullptr, 0, 0) >= 0) {
            bool HashOk = true;
            size_t Offset = 0;
            while (Offset < Len) {
                const ULONG Chunk = (ULONG)((std::min)(Len - Offset, (size_t)0x40000000ULL));
                if (BCryptHashData(Hash, (PUCHAR)(Data + Offset), Chunk, 0) < 0) {
                    HashOk = false;
                    break;
                }
                Offset += Chunk;
            }
            if (HashOk && BCryptFinishHash(Hash, OutDigest.data(), (ULONG)OutDigest.size(), 0) >= 0) {
                Ok = true;
            }
            BCryptDestroyHash(Hash);
        }
        BCryptCloseAlgorithmProvider(Alg, 0);
    }
    if (!Ok) OutDigest.clear();
    return Ok;
}

struct DerTlv {
    uint8_t Tag = 0;
    size_t Start = 0;
    size_t HeaderLen = 0;
    size_t ValueLen = 0;
    size_t End = 0;
};

bool ParseDerTlv(const uint8_t* Buf, size_t BufLen, size_t Pos, DerTlv& Out) {
    if (!Buf || Pos + 2 > BufLen) return false;
    Out.Tag = Buf[Pos];
    Out.Start = Pos;
    uint8_t LenByte = Buf[Pos + 1];
    if ((LenByte & 0x80u) == 0u) {
        Out.HeaderLen = 2u;
        Out.ValueLen = LenByte;
    } else {
        size_t NumLenBytes = LenByte & 0x7Fu;
        if (NumLenBytes == 0 || NumLenBytes > 4 || Pos + 2 + NumLenBytes > BufLen) return false;
        size_t ValLen = 0;
        for (size_t I = 0; I < NumLenBytes; ++I) {
            ValLen = (ValLen << 8) | Buf[Pos + 2 + I];
        }
        Out.HeaderLen = 2u + NumLenBytes;
        Out.ValueLen = ValLen;
    }
    if (Out.ValueLen > BufLen - (Pos + Out.HeaderLen)) return false;
    Out.End = Pos + Out.HeaderLen + Out.ValueLen;
    return true;
}

bool ParseX509Certificate(const uint8_t* Buf, size_t BufLen, size_t Pos, CertMemberSpec& Out, size_t* OutNextPos) {
    DerTlv CertTlv{};
    if (!ParseDerTlv(Buf, BufLen, Pos, CertTlv) || CertTlv.Tag != 0x30u) return false;
    DerTlv TbsTlv{};
    if (!ParseDerTlv(Buf, CertTlv.End, CertTlv.Start + CertTlv.HeaderLen, TbsTlv) || TbsTlv.Tag != 0x30u) return false;

    CertMemberSpec Spec;
    Spec.DigestAlgId = kCalgSha256;
    if (!ComputeSha256(Buf + TbsTlv.Start, TbsTlv.End - TbsTlv.Start, Spec.Digest)) return false;
    Spec.CertDerBytes.assign(Buf + CertTlv.Start, Buf + CertTlv.End);

    // Best-effort extraction of RFC 5280 Issuer and Subject TLVs for chain ordering.
    size_t FieldPos = TbsTlv.Start + TbsTlv.HeaderLen;
    DerTlv Field{};
    if (ParseDerTlv(Buf, TbsTlv.End, FieldPos, Field) && Field.Tag == 0xA0u) {
        FieldPos = Field.End; // optional explicit [0] version
    }
    // serialNumber, signature, issuer, validity, subject
    for (int Idx = 0; Idx < 5; ++Idx) {
        if (!ParseDerTlv(Buf, TbsTlv.End, FieldPos, Field)) break;
        if (Idx == 2 && Field.Tag == 0x30u) {
            Spec.IssuerBytes.assign(Buf + Field.Start, Buf + Field.End);
        } else if (Idx == 4 && Field.Tag == 0x30u) {
            Spec.SubjectBytes.assign(Buf + Field.Start, Buf + Field.End);
        }
        FieldPos = Field.End;
    }

    Out = std::move(Spec);
    if (OutNextPos) *OutNextPos = CertTlv.End;
    return true;
}

void OrderCertChainLeafFirst(std::vector<CertMemberSpec>& Chain) {
    if (Chain.size() <= 1) return;
    // Find a certificate whose Subject is not the Issuer of any other cert in the set.
    size_t LeafIdx = 0;
    bool FoundLeaf = false;
    for (size_t I = 0; I < Chain.size(); ++I) {
        if (Chain[I].SubjectBytes.empty()) continue;
        bool IsIssuerOfAnother = false;
        for (size_t J = 0; J < Chain.size(); ++J) {
            if (I == J) continue;
            if (!Chain[J].IssuerBytes.empty() && Chain[J].IssuerBytes == Chain[I].SubjectBytes) {
                IsIssuerOfAnother = true;
                break;
            }
        }
        if (!IsIssuerOfAnother) {
            LeafIdx = I;
            FoundLeaf = true;
            break;
        }
    }
    if (!FoundLeaf) return;

    std::vector<bool> Used(Chain.size(), false);
    std::vector<CertMemberSpec> Ordered;
    Ordered.reserve(Chain.size());

    size_t Cur = LeafIdx;
    while (Cur < Chain.size() && !Used[Cur]) {
        Used[Cur] = true;
        const std::vector<uint8_t> CurIssuer = Chain[Cur].IssuerBytes;
        Ordered.push_back(std::move(Chain[Cur]));
        if (CurIssuer.empty()) break;
        size_t Next = Chain.size();
        for (size_t J = 0; J < Chain.size(); ++J) {
            if (!Used[J] && !Chain[J].SubjectBytes.empty() && Chain[J].SubjectBytes == CurIssuer) {
                Next = J;
                break;
            }
        }
        Cur = Next;
    }
    for (size_t I = 0; I < Chain.size(); ++I) {
        if (!Used[I]) Ordered.push_back(std::move(Chain[I]));
    }
    Chain = std::move(Ordered);
}

bool ExtractCertsFromPkcs7(const uint8_t* Buf, size_t BufLen, std::vector<CertMemberSpec>& OutChain) {
    DerTlv ContentInfo{};
    if (!ParseDerTlv(Buf, BufLen, 0, ContentInfo) || ContentInfo.Tag != 0x30u) return false;
    DerTlv Oid{};
    if (!ParseDerTlv(Buf, ContentInfo.End, ContentInfo.Start + ContentInfo.HeaderLen, Oid) || Oid.Tag != 0x06u) return false;
    DerTlv ContentWrap{};
    if (!ParseDerTlv(Buf, ContentInfo.End, Oid.End, ContentWrap) || ContentWrap.Tag != 0xA0u) return false;
    DerTlv SignedData{};
    if (!ParseDerTlv(Buf, ContentWrap.End, ContentWrap.Start + ContentWrap.HeaderLen, SignedData) || SignedData.Tag != 0x30u) return false;

    size_t Pos = SignedData.Start + SignedData.HeaderLen;
    // Skip version, digestAlgorithms, encapContentInfo (3 elements).
    for (int I = 0; I < 3; ++I) {
        DerTlv Skip{};
        if (!ParseDerTlv(Buf, SignedData.End, Pos, Skip)) return false;
        Pos = Skip.End;
    }
    DerTlv CertsSet{};
    if (!ParseDerTlv(Buf, SignedData.End, Pos, CertsSet) || CertsSet.Tag != 0xA0u) return false;

    size_t CPos = CertsSet.Start + CertsSet.HeaderLen;
    std::vector<CertMemberSpec> Parsed;
    while (CPos < CertsSet.End) {
        DerTlv Item{};
        if (!ParseDerTlv(Buf, CertsSet.End, CPos, Item)) break;
        if (Item.Tag == 0x30u) {
            CertMemberSpec Member;
            size_t NextPos = Item.End;
            if (ParseX509Certificate(Buf, CertsSet.End, CPos, Member, &NextPos)) {
                Parsed.push_back(std::move(Member));
            }
            CPos = NextPos;
        } else {
            CPos = Item.End;
        }
    }
    if (Parsed.empty()) return false;
    OrderCertChainLeafFirst(Parsed);
    OutChain = std::move(Parsed);
    return true;
}

// szOID_NESTED_SIGNATURE (1.3.6.1.4.1.311.2.4.1) DER-encoded OID TLV
constexpr uint8_t kNestedSigOid[] = {
    0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x04, 0x01
};

bool ExtractNestedCertsFromPkcs7(const uint8_t* Buf, size_t BufLen, std::vector<CertMemberSpec>& OutChain) {
    if (!Buf || BufLen < sizeof(kNestedSigOid) + 4) return false;
    for (size_t Pos = 0; Pos + sizeof(kNestedSigOid) < BufLen; ++Pos) {
        if (Buf[Pos] != kNestedSigOid[0] || memcmp(Buf + Pos, kNestedSigOid, sizeof(kNestedSigOid)) != 0) {
            continue;
        }
        DerTlv SetTlv{};
        if (!ParseDerTlv(Buf, BufLen, Pos + sizeof(kNestedSigOid), SetTlv) || SetTlv.Tag != 0x31u) {
            continue;
        }
        const size_t InnerPos = SetTlv.Start + SetTlv.HeaderLen;
        if (InnerPos < SetTlv.End && ExtractCertsFromPkcs7(Buf + InnerPos, SetTlv.End - InnerPos, OutChain)) {
            return true;
        }
    }
    return false;
}

bool ExtractCertChainFromPeBytes(const uint8_t* Buf, size_t BufLen, bool PreferNested, std::vector<CertMemberSpec>& OutChain) {
    if (BufLen < 0x40 || Buf[0] != 'M' || Buf[1] != 'Z') return false;
    uint32_t PeOff = 0;
    memcpy(&PeOff, Buf + 0x3C, sizeof(PeOff));
    if (PeOff > BufLen || BufLen - PeOff < 0x18) return false;
    if (memcmp(Buf + PeOff, "PE\0\0", 4) != 0) return false;

    uint16_t OptSize = 0;
    memcpy(&OptSize, Buf + PeOff + 20, sizeof(OptSize));
    const size_t OptOff = (size_t)PeOff + 24;
    if (OptOff > BufLen || OptSize < 2 || BufLen - OptOff < OptSize) return false;

    uint16_t Magic = 0;
    memcpy(&Magic, Buf + OptOff, sizeof(Magic));
    size_t NumDdOff = 0;
    size_t DdBaseOff = 0;
    if (Magic == 0x010Bu && OptSize >= 96) {
        NumDdOff = OptOff + 92;
        DdBaseOff = OptOff + 96;
    } else if (Magic == 0x020Bu && OptSize >= 112) {
        NumDdOff = OptOff + 108;
        DdBaseOff = OptOff + 112;
    } else {
        return false;
    }
    uint32_t NumDd = 0;
    memcpy(&NumDd, Buf + NumDdOff, sizeof(NumDd));
    if (NumDd <= 4 || (DdBaseOff + 5 * 8) > OptOff + OptSize) return false;

    uint32_t SecOff = 0, SecSize = 0;
    memcpy(&SecOff, Buf + DdBaseOff + 4 * 8, sizeof(SecOff));
    memcpy(&SecSize, Buf + DdBaseOff + 4 * 8 + 4, sizeof(SecSize));
    if (!SecOff || SecSize < 8 || SecOff > BufLen || SecSize > BufLen - SecOff) return false;

    size_t Pos = SecOff;
    const size_t SecEnd = (size_t)SecOff + SecSize;
    while (Pos + 8 <= SecEnd) {
        uint32_t DwLen = 0;
        uint16_t WRev = 0, WType = 0;
        memcpy(&DwLen, Buf + Pos, sizeof(DwLen));
        memcpy(&WRev, Buf + Pos + 4, sizeof(WRev));
        memcpy(&WType, Buf + Pos + 6, sizeof(WType));
        (void)WRev;
        if (DwLen < 8 || DwLen > SecEnd - Pos) break;
        if (WType == kWinCertTypePkcsSignedData) {
            const uint8_t* PkBuf = Buf + Pos + 8;
            const size_t PkLen = DwLen - 8;
            const bool Ok = PreferNested
                ? (ExtractNestedCertsFromPkcs7(PkBuf, PkLen, OutChain) || ExtractCertsFromPkcs7(PkBuf, PkLen, OutChain))
                : (ExtractCertsFromPkcs7(PkBuf, PkLen, OutChain) || ExtractNestedCertsFromPkcs7(PkBuf, PkLen, OutChain));
            if (Ok) return true;
        }
        size_t Step = ((size_t)DwLen + 7u) & ~7ULL;
        if (Step > SecEnd - Pos) break;
        Pos += Step;
    }
    return false;
}

bool ParseCertMemberJson(const MiniJson::Value& Obj, CertMemberSpec& Out) {
    if (!Obj.IsObject()) return false;
    CertMemberSpec Spec;
    Spec.DigestAlgId = (uint32_t)Obj.GetU64Or("digest_alg_id", kCalgSha256);

    std::string DigestHex = Obj.GetString("tbs_sha256");
    if (DigestHex.empty()) DigestHex = Obj.GetString("digest_hex");
    if (!DigestHex.empty()) {
        if (!ParseHexBytesStrict(DigestHex, Spec.Digest) || Spec.Digest.empty() || Spec.Digest.size() > 64) {
            return false;
        }
    }
    std::string Subj = Obj.GetString("subject");
    if (!Subj.empty()) Spec.SubjectBytes.assign(Subj.begin(), Subj.end());
    std::string Iss = Obj.GetString("issuer");
    if (!Iss.empty()) Spec.IssuerBytes.assign(Iss.begin(), Iss.end());

    std::string CertDerHex = Obj.GetString("cert_der_hex");
    if (!CertDerHex.empty()) {
        if (!ParseHexBytesStrict(CertDerHex, Spec.CertDerBytes)) return false;
        if (Spec.Digest.empty() && !Spec.CertDerBytes.empty()) {
            CertMemberSpec Parsed;
            if (!ParseX509Certificate(Spec.CertDerBytes.data(), Spec.CertDerBytes.size(), 0, Parsed, nullptr)) {
                return false;
            }
            Spec.Digest = std::move(Parsed.Digest);
            if (Spec.SubjectBytes.empty()) Spec.SubjectBytes = std::move(Parsed.SubjectBytes);
            if (Spec.IssuerBytes.empty()) Spec.IssuerBytes = std::move(Parsed.IssuerBytes);
        }
    }
    if (Spec.Digest.empty()) return false;
    Out = std::move(Spec);
    return true;
}

bool ParseRuleJson(const MiniJson::Value& Obj, const PolicyRuleSpec& Base, PolicyRuleSpec& Out) {
    if (!Obj.IsObject()) return false;
    PolicyRuleSpec R = Base;
    if (Obj.Contains("match")) R.Match = Obj.GetString("match");

    uint64_t Tmp = 0;
    if (Obj.TryGetU64Field("status", Tmp)) R.Status = (NTSTATUS)(uint32_t)Tmp;
    if (Obj.TryGetU64Field("verification_status", Tmp)) R.VerificationStatus = (uint32_t)Tmp;
    if (Obj.TryGetU64Field("flags", Tmp)) R.PolicyFlags = (uint32_t)Tmp;
    if (Obj.TryGetU64Field("hash_alg_id", Tmp)) R.HashAlgId = (uint32_t)Tmp;
    if (Obj.TryGetU64Field("signing_time", Tmp)) R.SigningTime = Tmp;

    bool FoundSigned = false;
    bool SignedVal = Obj.GetBoolOrInt("signed", R.Status >= 0, FoundSigned);
    if (FoundSigned) {
        R.Signed = SignedVal;
    } else if (Obj.Contains("status") && R.Status < 0) {
        R.Signed = false;
    }

    bool FoundNested = false;
    bool NestedVal = Obj.GetBoolOrInt("prefer_nested_signature", false, FoundNested);
    if (FoundNested) {
        R.PreferNestedSignature = NestedVal;
    }

    if (Obj.Contains("file_hash")) {
        std::string Fh = Obj.GetString("file_hash");
        if (!Fh.empty() && !ParseHexBytesStrict(Fh, R.FileHash)) return false;
    }
    if (Obj.Contains("cert_file")) {
        R.CertFilePath = Obj.GetString("cert_file");
    }

    if (const MiniJson::Value* ChainVal = Obj.Find("cert_chain")) {
        if (!ChainVal->IsArray()) return false;
        R.CertChain.clear();
        for (const auto& Entry : ChainVal->ArrVal) {
            CertMemberSpec M;
            if (!ParseCertMemberJson(Entry, M)) return false;
            R.CertChain.push_back(std::move(M));
        }
    } else if (Obj.Contains("tbs_sha256") || Obj.Contains("digest_hex")) {
        CertMemberSpec M;
        if (!ParseCertMemberJson(Obj, M)) return false;
        R.CertChain.clear();
        R.CertChain.push_back(std::move(M));
    }

    if (const MiniJson::Value* TsVal = Obj.Find("timestamp_cert_chain")) {
        if (!TsVal->IsArray()) return false;
        R.TimestampCertChain.clear();
        for (const auto& Entry : TsVal->ArrVal) {
            CertMemberSpec M;
            if (!ParseCertMemberJson(Entry, M)) return false;
            R.TimestampCertChain.push_back(std::move(M));
        }
    }

    Out = std::move(R);
    return true;
}

bool ReadGuestFileObjectName(uc_engine* Uc, uint64_t FileObjectUc, std::wstring& OutName) {
    OutName.clear();
    if (!Uc || !FileObjectUc) return false;
    struct UnicodeStringRaw {
        uint16_t Length;
        uint16_t MaximumLength;
        uint32_t Pad;
        uint64_t Buffer;
    } Us{};
    const uint64_t FileNameOff = offsetof(_FILE_OBJECT, FileName);
    if (!UnicornMem::ReadGuestBytes(Uc, FileObjectUc + FileNameOff, &Us, sizeof(Us))) return false;
    if (!Us.Buffer || Us.Length == 0 || (Us.Length & 1u) != 0u || Us.Length > 1024u) return false;
    OutName.resize(Us.Length / sizeof(wchar_t));
    if (!UnicornMem::ReadGuestBytes(Uc, Us.Buffer, OutName.data(), Us.Length)) {
        OutName.clear();
        return false;
    }
    return true;
}

std::wstring QueryHostPathFromFileObject(uint64_t FileObjectUc) {
    uintptr_t HRaw = HandleManager::GetHandle((uintptr_t)FileObjectUc);
    if (!HRaw || HRaw == (uintptr_t)-1 || HRaw == (uintptr_t)-2 || HRaw == (uintptr_t)INVALID_HANDLE_VALUE) {
        return {};
    }
    if (!HandleManager::IsOwnedHostHandle((void*)HRaw)) {
        return {};
    }
    wchar_t PathBuf[MAX_PATH * 2] = {};
    DWORD Got = GetFinalPathNameByHandleW((HANDLE)HRaw, PathBuf, (DWORD)(sizeof(PathBuf) / sizeof(wchar_t)), FILE_NAME_NORMALIZED);
    if (Got == 0 || Got >= (DWORD)(sizeof(PathBuf) / sizeof(wchar_t))) return {};
    std::wstring Res(PathBuf, Got);
    if (Res.rfind(L"\\\\?\\", 0) == 0) Res.erase(0, 4);
    return Res;
}

std::wstring StripNtPrefix(const std::wstring& NtPath) {
    if (NtPath.rfind(L"\\??\\", 0) == 0) return NtPath.substr(4);
    if (NtPath.rfind(L"\\DosDevices\\", 0) == 0) return NtPath.substr(12);
    return NtPath;
}

void BuildSyntheticDigest(uint64_t Seed, const std::string& NameLower, uint32_t Len, std::vector<uint8_t>& Out) {
    Out.assign(Len, 0u);
    for (uint32_t I = 0; I < Len; ++I) {
        uint8_t Ch = NameLower.empty() ? 0u : (uint8_t)NameLower[I % NameLower.size()];
        Out[I] = (uint8_t)(((Seed >> ((I & 7u) * 8u)) ^ Ch ^ (I * 0x9Du + 0x5Au)) & 0xFFu);
    }
}

uint64_t AlignUp8(uint64_t V) {
    return (V + 7ULL) & ~7ULL;
}

uint64_t AllocateAndWriteCertChain(uc_engine* Uc, const std::vector<CertMemberSpec>& Chain) {
    if (!Uc || Chain.empty()) return 0;
    uint64_t BlobCursor = AlignUp8((uint64_t)kHeaderSize + (uint64_t)Chain.size() * (uint64_t)kMemberSize);
    for (const auto& M : Chain) {
        if (!M.SubjectBytes.empty()) BlobCursor = AlignUp8(BlobCursor + M.SubjectBytes.size());
        if (!M.IssuerBytes.empty()) BlobCursor = AlignUp8(BlobCursor + M.IssuerBytes.size());
        if (!M.CertDerBytes.empty()) BlobCursor = AlignUp8(BlobCursor + M.CertDerBytes.size());
    }
    const size_t TotalBytes = (size_t)BlobCursor;
    uint64_t HeaderUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'iCiC');
    if (!HeaderUc) return 0;

    std::vector<uint8_t> Buf(TotalBytes, 0u);
    CiCertChainInfoHeaderRaw Hdr{};
    Hdr.BufferSize = (uint32_t)TotalBytes;
    Hdr.PtrToCertChainMembers = HeaderUc + kHeaderSize;
    Hdr.NumberOfCertChainMembers = (uint32_t)Chain.size();
    memcpy(Buf.data(), &Hdr, sizeof(Hdr));

    size_t WriteOff = (size_t)AlignUp8((uint64_t)kHeaderSize + (uint64_t)Chain.size() * (uint64_t)kMemberSize);
    auto AppendBlob = [&](const std::vector<uint8_t>& Data, CiAsn1BlobPtrRaw& Dst) {
        if (Data.empty()) return;
        Dst.Size = (uint32_t)Data.size();
        Dst.DataPtr = HeaderUc + WriteOff;
        memcpy(Buf.data() + WriteOff, Data.data(), Data.size());
        WriteOff = (size_t)AlignUp8((uint64_t)WriteOff + Data.size());
    };

    for (size_t I = 0; I < Chain.size(); ++I) {
        const auto& Src = Chain[I];
        CiCertChainMemberRaw Raw{};
        Raw.DigestIdentifier = Src.DigestAlgId ? Src.DigestAlgId : kCalgSha256;
        const size_t CopyLen = (std::min)(Src.Digest.size(), sizeof(Raw.DigestBuffer));
        Raw.DigestSize = (uint32_t)CopyLen;
        if (CopyLen > 0) memcpy(Raw.DigestBuffer, Src.Digest.data(), CopyLen);
        AppendBlob(Src.SubjectBytes, Raw.SubjectName);
        AppendBlob(Src.IssuerBytes, Raw.IssuerName);
        AppendBlob(Src.CertDerBytes, Raw.Certificate);
        memcpy(Buf.data() + kHeaderSize + I * kMemberSize, &Raw, sizeof(Raw));
    }

    if (!UnicornMem::WriteGuestBytes(Uc, HeaderUc, Buf.data(), Buf.size())) {
        UnicornMem::FreePool(Uc, HeaderUc);
        return 0;
    }
    return HeaderUc;
}

void ZeroPolicyInfo(uc_engine* Uc, uint64_t PolicyInfoUc) {
    if (!Uc || !PolicyInfoUc) return;
    uint8_t Zero[kPolicyInfoSize] = {};
    UnicornMem::WriteGuestBytes(Uc, PolicyInfoUc, Zero, sizeof(Zero));
}

} // namespace

bool ExtractCertChainFromHostFile(
    const std::wstring& HostPath,
    std::vector<CertMemberSpec>& OutChain,
    std::vector<uint8_t>* OutFileSha256,
    bool PreferNested) {
    OutChain.clear();
    if (HostPath.empty()) return false;
    HANDLE H = CreateFileW(HostPath.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    if (H == INVALID_HANDLE_VALUE) return false;

    LARGE_INTEGER FileSize{};
    if (!GetFileSizeEx(H, &FileSize) || FileSize.QuadPart <= 0 || (uint64_t)FileSize.QuadPart > kMaxCertFileBytes) {
        CloseHandle(H);
        return false;
    }
    std::vector<uint8_t> Data((size_t)FileSize.QuadPart);
    size_t TotalRead = 0;
    while (TotalRead < Data.size()) {
        DWORD ToRead = (DWORD)((std::min)(Data.size() - TotalRead, (size_t)0x1000000u));
        DWORD Got = 0;
        if (!ReadFile(H, Data.data() + TotalRead, ToRead, &Got, nullptr) || Got == 0) {
            CloseHandle(H);
            return false;
        }
        TotalRead += Got;
    }
    CloseHandle(H);

    if (OutFileSha256) {
        ComputeSha256(Data.data(), Data.size(), *OutFileSha256);
    }
    if (ExtractCertChainFromPeBytes(Data.data(), Data.size(), PreferNested, OutChain)) {
        return true;
    }
    if (!Data.empty() && Data[0] == 0x30u) {
        CertMemberSpec Single;
        if (ParseX509Certificate(Data.data(), Data.size(), 0, Single, nullptr)) {
            OutChain.push_back(std::move(Single));
            return true;
        }
    }
    return false;
}

bool LoadConfigJson(const std::string& Path) {
    std::ifstream In(Path, std::ios::binary);
    if (!In.is_open()) return false;
    std::ostringstream Ss;
    Ss << In.rdbuf();
    std::string Content = Ss.str();
    if (Content.size() >= 3 &&
        (unsigned char)Content[0] == 0xEF &&
        (unsigned char)Content[1] == 0xBB &&
        (unsigned char)Content[2] == 0xBF) {
        Content.erase(0, 3);
    }
    MiniJson::Value Root;
    std::string Err;
    if (!MiniJson::Parse(Content, Root, &Err) || !Root.IsObject()) {
        Logger::Log("{RED}[CI] Failed to parse CI config %s: %s{RESET}\n", Path.c_str(), Err.c_str());
        return false;
    }
    return ApplyConfigObject(Root, /*ResetExisting=*/false);
}

bool ApplyConfigObject(const MiniJson::Value& Obj, bool ResetExisting) {
    if (!Obj.IsObject()) return false;

    bool DummyFound = false;
    const bool DoReset = ResetExisting || Obj.GetBoolOrInt("reset", false, DummyFound);
    bool HasExtract = false;
    const bool ExtractVal = Obj.GetBoolOrInt("extract_host_pe_certs", true, HasExtract);

    const MiniJson::Value* DefObj = Obj.Find("default");
    const MiniJson::Value* RulesObj = Obj.Find("rules");
    const bool IsFullConfig = (DefObj != nullptr || RulesObj != nullptr || Obj.Contains("extract_host_pe_certs") || Obj.Contains("reset"));
    const bool IsShorthandRule = !IsFullConfig && (
        Obj.Contains("match") || Obj.Contains("tbs_sha256") || Obj.Contains("digest_hex") ||
        Obj.Contains("status") || Obj.Contains("signed") || Obj.Contains("cert_chain") ||
        Obj.Contains("cert_file") || Obj.Contains("file_hash"));

    PolicyRuleSpec NewDefault;
    std::vector<PolicyRuleSpec> NewRules;
    bool UpdateDefault = false;
    bool ReplaceRules = false;
    bool UpsertShorthand = false;
    PolicyRuleSpec ShorthandRule;

    PolicyRuleSpec BaseRule;
    {
        std::lock_guard<std::mutex> G(gPolicyMu);
        BaseRule = DoReset ? PolicyRuleSpec{} : gDefaultRule;
    }

    if (DefObj) {
        if (!ParseRuleJson(*DefObj, BaseRule, NewDefault)) return false;
        UpdateDefault = true;
    }
    if (RulesObj) {
        if (!RulesObj->IsArray()) return false;
        ReplaceRules = true;
        for (const auto& Entry : RulesObj->ArrVal) {
            PolicyRuleSpec R;
            if (!ParseRuleJson(Entry, PolicyRuleSpec{}, R)) return false;
            NewRules.push_back(std::move(R));
        }
    }
    if (IsShorthandRule) {
        if (!ParseRuleJson(Obj, BaseRule, ShorthandRule)) return false;
        UpsertShorthand = true;
    }

    std::lock_guard<std::mutex> G(gPolicyMu);
    if (DoReset) {
        gDefaultRule = PolicyRuleSpec{};
        gRules.clear();
        gExtractHostPeCerts = true;
    }
    if (HasExtract) gExtractHostPeCerts = ExtractVal;
    if (UpdateDefault) gDefaultRule = std::move(NewDefault);
    if (ReplaceRules) gRules = std::move(NewRules);
    if (UpsertShorthand) {
        if (ShorthandRule.Match.empty()) {
            gDefaultRule = std::move(ShorthandRule);
        } else {
            const std::string KeyLower = ToLowerAscii(ShorthandRule.Match);
            gRules.erase(
                std::remove_if(gRules.begin(), gRules.end(), [&](const PolicyRuleSpec& Existing) {
                    return ToLowerAscii(Existing.Match) == KeyLower;
                }),
                gRules.end());
            gRules.insert(gRules.begin(), std::move(ShorthandRule));
        }
    }
    return true;
}

void Reset() {
    std::lock_guard<std::mutex> G(gPolicyMu);
    gExtractHostPeCerts = true;
    gDefaultRule = PolicyRuleSpec{};
    gRules.clear();
}

NTSTATUS ValidateFileObject(
    uc_engine* Uc,
    uint64_t FileObjectUc,
    uint32_t PolicyFlags,
    uint32_t Reserved,
    uint64_t PolicyInfoUc,
    uint64_t TimeStampPolicyInfoUc,
    uint64_t SigningTimeUc,
    uint64_t HashUc,
    uint64_t HashSizeUc,
    uint64_t HashAlgIdUc) {
    (void)PolicyFlags;
    (void)Reserved;
    if (!FileObjectUc) return STATUS_INVALID_PARAMETER;
    if (!Uc) return (NTSTATUS)0xC0000001L;

    ZeroPolicyInfo(Uc, PolicyInfoUc);
    ZeroPolicyInfo(Uc, TimeStampPolicyInfoUc);

    std::wstring GuestNtPath;
    ReadGuestFileObjectName(Uc, FileObjectUc, GuestNtPath);
    std::wstring HostPath = QueryHostPathFromFileObject(FileObjectUc);
    const std::string NtLower = ToLowerAscii(WideToUtf8(GuestNtPath));
    const std::string HostLower = ToLowerAscii(WideToUtf8(HostPath));

    PolicyRuleSpec Matched;
    bool ExtractHostPe = true;
    {
        std::lock_guard<std::mutex> G(gPolicyMu);
        ExtractHostPe = gExtractHostPeCerts;
        bool Found = false;
        for (const auto& R : gRules) {
            if (R.Match.empty()) continue;
            const std::string Needle = ToLowerAscii(R.Match);
            if ((!NtLower.empty() && NtLower.find(Needle) != std::string::npos) ||
                (!HostLower.empty() && HostLower.find(Needle) != std::string::npos)) {
                Matched = R;
                Found = true;
                break;
            }
        }
        if (!Found) Matched = gDefaultRule;
    }

    if (Matched.Status < 0) {
        if (HashAlgIdUc) {
            uint32_t AlgOut = 0;
            UnicornMem::WriteGuestBytes(Uc, HashAlgIdUc, &AlgOut, sizeof(AlgOut));
        }
        return Matched.Status;
    }

    // Resolve file hash and certificate chain before allocating guest pool memory.
    std::vector<CertMemberSpec> Chain = Matched.CertChain;
    std::vector<uint8_t> FileHash = Matched.FileHash;
    if (Matched.Signed && Chain.empty() && !Matched.CertFilePath.empty()) {
        std::vector<uint8_t> ExtractedFileHash;
        if (ExtractCertChainFromHostFile(Utf8ToWide(Matched.CertFilePath), Chain, FileHash.empty() ? &ExtractedFileHash : nullptr, Matched.PreferNestedSignature)) {
            if (FileHash.empty() && !ExtractedFileHash.empty()) FileHash = std::move(ExtractedFileHash);
        }
    }
    if (Matched.Signed && Chain.empty() && ExtractHostPe) {
        std::wstring Candidate = !HostPath.empty() ? HostPath : StripNtPrefix(GuestNtPath);
        if (!Candidate.empty() && GetFileAttributesW(Candidate.c_str()) != INVALID_FILE_ATTRIBUTES) {
            std::vector<uint8_t> ExtractedFileHash;
            if (ExtractCertChainFromHostFile(Candidate, Chain, FileHash.empty() ? &ExtractedFileHash : nullptr, Matched.PreferNestedSignature)) {
                if (FileHash.empty() && !ExtractedFileHash.empty()) FileHash = std::move(ExtractedFileHash);
            }
        }
    }
    if (Matched.Signed && Chain.empty()) {
        CertMemberSpec Synthetic;
        Synthetic.DigestAlgId = Matched.HashAlgId ? Matched.HashAlgId : kCalgSha256;
        BuildSyntheticDigest(FileObjectUc, NtLower, 32u, Synthetic.Digest);
        Chain.push_back(std::move(Synthetic));
    }
    if (FileHash.empty()) {
        BuildSyntheticDigest(FileObjectUc ^ 0x5A5A5A5AULL, NtLower, 32u, FileHash);
    }

    if (HashUc && HashSizeUc) {
        uint32_t Cap = 0;
        if (UnicornMem::ReadGuestBytes(Uc, HashSizeUc, &Cap, sizeof(Cap))) {
            const uint32_t DigestLen = (uint32_t)FileHash.size();
            if (Cap < DigestLen) {
                UnicornMem::WriteGuestBytes(Uc, HashSizeUc, &DigestLen, sizeof(DigestLen));
                return STATUS_BUFFER_TOO_SMALL;
            }
        }
    }

    uint64_t MainChainUc = 0;
    uint64_t TsChainUc = 0;
    if (PolicyInfoUc) {
        CiPolicyInfoRaw Pi{};
        Pi.Size = kPolicyInfoSize;
        Pi.VerificationStatus = Matched.VerificationStatus;
        Pi.Flags = Matched.PolicyFlags;
        if (Matched.Signed && !Chain.empty()) {
            MainChainUc = AllocateAndWriteCertChain(Uc, Chain);
            Pi.CertChainInfoPtr = MainChainUc;
        }
        UnicornMem::WriteGuestBytes(Uc, PolicyInfoUc, &Pi, sizeof(Pi));
    }
    if (TimeStampPolicyInfoUc) {
        CiPolicyInfoRaw TsPi{};
        TsPi.Size = kPolicyInfoSize;
        TsPi.VerificationStatus = Matched.VerificationStatus;
        if (Matched.Signed && !Matched.TimestampCertChain.empty()) {
            TsChainUc = AllocateAndWriteCertChain(Uc, Matched.TimestampCertChain);
            TsPi.CertChainInfoPtr = TsChainUc;
        }
        UnicornMem::WriteGuestBytes(Uc, TimeStampPolicyInfoUc, &TsPi, sizeof(TsPi));
    }
    if (SigningTimeUc) {
        uint64_t St = Matched.SigningTime;
        UnicornMem::WriteGuestBytes(Uc, SigningTimeUc, &St, sizeof(St));
    }
    if (HashAlgIdUc) {
        uint32_t Alg = Matched.HashAlgId ? Matched.HashAlgId : kCalgSha256;
        UnicornMem::WriteGuestBytes(Uc, HashAlgIdUc, &Alg, sizeof(Alg));
    }
    if (HashUc && HashSizeUc) {
        const uint32_t DigestLen = (uint32_t)FileHash.size();
        UnicornMem::WriteGuestBytes(Uc, HashUc, FileHash.data(), DigestLen);
        UnicornMem::WriteGuestBytes(Uc, HashSizeUc, &DigestLen, sizeof(DigestLen));
    }
    (void)MainChainUc;
    (void)TsChainUc;
    return Matched.Status;
}

void FreePolicyInfo(uc_engine* Uc, uint64_t PolicyInfoUc) {
    if (!Uc || !PolicyInfoUc) return;
    uint32_t Sz = 0;
    if (!UnicornMem::ReadGuestBytes(Uc, PolicyInfoUc, &Sz, sizeof(Sz)) || Sz < sizeof(uint32_t) || Sz > 0x200u) {
        return;
    }
    if (Sz >= 0x18u) {
        uint64_t ChainPtr = 0;
        if (UnicornMem::ReadGuestBytes(Uc, PolicyInfoUc + offsetof(CiPolicyInfoRaw, CertChainInfoPtr), &ChainPtr, sizeof(ChainPtr))) {
            if (ChainPtr && UnicornMem::IsTracked(ChainPtr)) {
                UnicornMem::FreePool(Uc, ChainPtr);
            }
        }
    }
    std::vector<uint8_t> Zero(Sz, 0u);
    UnicornMem::WriteGuestBytes(Uc, PolicyInfoUc, Zero.data(), Zero.size());
}

} // namespace CiPolicy
