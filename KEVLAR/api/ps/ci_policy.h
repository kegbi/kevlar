#pragma once

#include <cstdint>
#include <string>
#include <vector>
#include <windows.h>

struct uc_struct;
typedef struct uc_struct uc_engine;

namespace MiniJson {
struct Value;
}

namespace CiPolicy {

#pragma pack(push, 1)
struct CiAsn1BlobPtrRaw {
    uint32_t Size;
    uint32_t Pad;
    uint64_t DataPtr;
};

struct CiCertChainMemberRaw {
    uint32_t DigestIdentifier;
    uint32_t DigestSize;
    uint8_t DigestBuffer[64];
    CiAsn1BlobPtrRaw SubjectName;
    CiAsn1BlobPtrRaw IssuerName;
    CiAsn1BlobPtrRaw Certificate;
};

struct CiCertChainInfoHeaderRaw {
    uint32_t BufferSize;
    uint32_t Pad0;
    uint64_t PtrToPublicKeys;
    uint32_t NumberOfPublicKeys;
    uint32_t Pad1;
    uint64_t PtrToEkus;
    uint32_t NumberOfEkus;
    uint32_t Pad2;
    uint64_t PtrToCertChainMembers;
    uint32_t NumberOfCertChainMembers;
    uint32_t Pad3;
    uint64_t PtrToSpecificValues;
    uint32_t NumberOfSpecificValues;
    uint32_t Pad4;
};

struct CiPolicyInfoRaw {
    uint32_t Size;
    uint32_t VerificationStatus;
    uint32_t Flags;
    uint32_t Pad0;
    uint64_t CertChainInfoPtr;
    uint64_t RevocationTime;
    uint64_t NotBeforeTime;
    uint64_t NotAfterTime;
};
#pragma pack(pop)

static_assert(sizeof(CiAsn1BlobPtrRaw) == 0x10, "CiAsn1BlobPtrRaw size mismatch");
static_assert(sizeof(CiCertChainMemberRaw) == 0x78, "CiCertChainMemberRaw size mismatch");
static_assert(sizeof(CiCertChainInfoHeaderRaw) == 0x48, "CiCertChainInfoHeaderRaw size mismatch");
static_assert(sizeof(CiPolicyInfoRaw) == 0x30, "CiPolicyInfoRaw size mismatch");
static_assert(offsetof(CiPolicyInfoRaw, CertChainInfoPtr) == 0x10, "CiPolicyInfoRaw.CertChainInfoPtr offset mismatch");
static_assert(offsetof(CiCertChainInfoHeaderRaw, PtrToCertChainMembers) == 0x28, "Header.PtrToCertChainMembers mismatch");
static_assert(offsetof(CiCertChainInfoHeaderRaw, NumberOfCertChainMembers) == 0x30, "Header.NumberOfCertChainMembers mismatch");
static_assert(offsetof(CiCertChainMemberRaw, DigestBuffer) == 0x08, "Member.DigestBuffer offset mismatch");

struct CertMemberSpec {
    uint32_t DigestAlgId = 0x800Cu; // CALG_SHA_256
    std::vector<uint8_t> Digest;
    std::vector<uint8_t> SubjectBytes;
    std::vector<uint8_t> IssuerBytes;
    std::vector<uint8_t> CertDerBytes;
};

struct PolicyRuleSpec {
    std::string Match;
    NTSTATUS Status = 0; // STATUS_SUCCESS
    uint32_t VerificationStatus = 0;
    uint32_t PolicyFlags = 0;
    uint32_t HashAlgId = 0x800Cu;
    uint64_t SigningTime = 0x01DB000000000000ULL;
    bool Signed = true;
    std::vector<uint8_t> FileHash;
    std::string CertFilePath;
    std::vector<CertMemberSpec> CertChain;
    std::vector<CertMemberSpec> TimestampCertChain;
    bool PreferNestedSignature = false;
};

bool LoadConfigJson(const std::string& Path);
bool ApplyConfigObject(const MiniJson::Value& Obj, bool ResetExisting = false);
void Reset();

bool ExtractCertChainFromHostFile(
    const std::wstring& HostPath,
    std::vector<CertMemberSpec>& OutChain,
    std::vector<uint8_t>* OutFileSha256 = nullptr,
    bool PreferNested = false);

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
    uint64_t HashAlgIdUc);

void FreePolicyInfo(uc_engine* Uc, uint64_t PolicyInfoUc);

} // namespace CiPolicy
