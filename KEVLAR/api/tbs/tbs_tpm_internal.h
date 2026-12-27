#pragma once

#include <bcrypt.h>
#include <cstdint>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace TbsTpmDetail {

constexpr uint32_t TBS_SUCCESS_CODE = 0x00000000u;
constexpr uint32_t TBS_E_INTERNAL_ERROR_CODE = 0x80284001u;
constexpr uint32_t TBS_E_BAD_PARAMETER_CODE = 0x80284002u;
constexpr uint32_t TBS_E_INSUFFICIENT_BUFFER_CODE = 0x80284005u;
constexpr uint32_t TBS_E_TPM_NOT_FOUND_CODE = 0x8028400Fu;

constexpr uint16_t TPM2_ST_NO_SESSIONS = 0x8001u;
constexpr uint16_t TPM2_ST_SESSIONS = 0x8002u;
constexpr uint16_t TPM2_ALG_RSA = 0x0001u;
constexpr uint16_t TPM2_ALG_SHA256 = 0x000Bu;
constexpr uint16_t TPM2_ALG_AES = 0x0006u;
constexpr uint16_t TPM2_ALG_NULL = 0x0010u;
constexpr uint16_t TPM2_ALG_RSASSA = 0x0014u;
constexpr uint16_t TPM2_ALG_ECDSA = 0x0018u;
constexpr uint16_t TPM2_ALG_ECC = 0x0023u;
constexpr uint16_t TPM2_ECC_NIST_P256 = 0x0003u;
constexpr uint32_t TPM2_GENERATED_VAL = 0xFF544347u;
constexpr uint16_t TPM2_ST_ATTEST_QUOTE = 0x8018u;
constexpr uint16_t TPM2_ST_ATTEST_CERTIFY = 0x8017u;
constexpr uint16_t TPM2_ST_CREATION = 0x8021u;

constexpr uint32_t TPM2_CC_EVICT_CONTROL = 0x00000120u;
constexpr uint32_t TPM2_CC_CREATE_PRIMARY = 0x00000131u;
constexpr uint32_t TPM2_CC_ACTIVATE_CRED = 0x00000147u;
constexpr uint32_t TPM2_CC_CERTIFY = 0x00000148u;
constexpr uint32_t TPM2_CC_NV_READ = 0x0000014Eu;
constexpr uint32_t TPM2_CC_POLICY_SECRET = 0x00000151u;
constexpr uint32_t TPM2_CC_CREATE = 0x00000153u;
constexpr uint32_t TPM2_CC_LOAD = 0x00000157u;
constexpr uint32_t TPM2_CC_QUOTE = 0x00000158u;
constexpr uint32_t TPM2_CC_FLUSH_CONTEXT = 0x00000165u;
constexpr uint32_t TPM2_CC_NV_READ_PUBLIC = 0x00000169u;
constexpr uint32_t TPM2_CC_READ_PUBLIC = 0x00000173u;
constexpr uint32_t TPM2_CC_START_AUTH_SESS = 0x00000176u;
constexpr uint32_t TPM2_CC_GET_CAPABILITY = 0x0000017Au;
constexpr uint32_t TPM2_CC_PCR_READ = 0x0000017Eu;

constexpr uint32_t TPM2_RC_SUCCESS = 0x00000000u;
constexpr uint32_t TPM2_RC_HANDLE = 0x0000008Bu;
constexpr uint32_t TPM2_RC_COMMAND_CODE = 0x00000143u;

constexpr uint32_t NV_RSA_EK_CERT = 0x01C00002u;
constexpr uint32_t NV_ECC_EK_CERT = 0x01C0000Au;
constexpr uint32_t PERSISTENT_RSA_EK = 0x81010001u;
constexpr uint32_t PERSISTENT_ECC_AK = 0x81010002u;

inline uint16_t ReadU16BE(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }
inline uint32_t ReadU32BE(const uint8_t* p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}
inline void AppendU8(std::vector<uint8_t>& out, uint8_t v) { out.push_back(v); }
inline void AppendU16BE(std::vector<uint8_t>& out, uint16_t v) {
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)(v & 0xFF));
}
inline void AppendU32BE(std::vector<uint8_t>& out, uint32_t v) {
    out.push_back((uint8_t)((v >> 24) & 0xFF));
    out.push_back((uint8_t)((v >> 16) & 0xFF));
    out.push_back((uint8_t)((v >> 8) & 0xFF));
    out.push_back((uint8_t)(v & 0xFF));
}
inline void AppendU64BE(std::vector<uint8_t>& out, uint64_t v) {
    AppendU32BE(out, (uint32_t)(v >> 32));
    AppendU32BE(out, (uint32_t)(v & 0xFFFFFFFFu));
}
inline void Append2B(std::vector<uint8_t>& out, const uint8_t* data, size_t len) {
    AppendU16BE(out, (uint16_t)len);
    if (len > 0) out.insert(out.end(), data, data + len);
}
inline void Append2BVec(std::vector<uint8_t>& out, const std::vector<uint8_t>& v) { Append2B(out, v.data(), v.size()); }

std::vector<uint8_t> Sha256Bytes(const uint8_t* data, size_t len);
std::vector<uint8_t> Sha1Bytes(const uint8_t* data, size_t len);
std::vector<uint8_t> Tpm2BNameOf(const std::vector<uint8_t>& area);
std::vector<uint8_t> HierarchyQnBytes(uint32_t hierarchyHandle);
std::vector<uint8_t> ComputeQualifiedNameFromParent(const std::vector<uint8_t>& parentQn, const std::vector<uint8_t>& childName);
std::vector<uint8_t> BuildSerializedCertStoreBlob(const std::vector<uint8_t>& derCert, std::wstring& outThumbUpper);
std::vector<uint8_t> DerTlv(uint8_t tag, const std::vector<uint8_t>& body);
std::vector<uint8_t> DerUnsignedInt(const uint8_t* bytes, size_t len);
std::vector<uint8_t> DerBitString(const std::vector<uint8_t>& inner);

struct StoredTpmKey {
    uint32_t handle = 0;
    uint16_t alg = TPM2_ALG_ECC;
    std::vector<uint8_t> publicArea;
    std::vector<uint8_t> name;
    std::vector<uint8_t> qualifiedName;
    BCRYPT_KEY_HANDLE hKey = nullptr;
};

struct SoftTpmState {
    std::mutex mu;
    bool initialized = false;
    bool vregSeeded = false;
    BCRYPT_ALG_HANDLE hRsaAlg = nullptr;
    BCRYPT_ALG_HANDLE hEcdsaAlg = nullptr;
    BCRYPT_KEY_HANDLE hRsaEkKey = nullptr;
    BCRYPT_KEY_HANDLE hRsaAkKey = nullptr;
    BCRYPT_KEY_HANDLE hEccKey = nullptr;
    std::vector<uint8_t> rsaModulus, rsaAkModulus, rsaEkPubBlob, rsaAkPubBlob, eccX, eccY;
    std::vector<uint8_t> rsaEkCertDer, eccEkCertDer, lastCreatedPublic;
    uint16_t lastCreatedAlg = TPM2_ALG_RSA;
    uint32_t tpmManufacturerBe = 0x414D4420u;
    uint32_t vendorStr1 = 0x414D4420u;
    uint32_t vendorStr2 = 0x6654504Du;
    uint32_t vendorStr3 = 0x322E3000u;
    uint32_t fwVer1 = 0x0003005Eu;
    uint32_t fwVer2 = 0x00010005u;
    std::string certCn = "AMD fTPM Endorsement Key";
    uint32_t nextTransient = 0x80000010u;
    uint32_t nextSession = 0x02000001u;
    uint32_t pcrUpdateCounter = 1u;
    std::unordered_map<uint32_t, StoredTpmKey> keys;

    static std::vector<uint8_t> BuildTcgEkAuthPolicy();
    std::vector<uint8_t> BuildTpmtPublicRsa(uint32_t attrs, uint16_t scheme, const std::vector<uint8_t>& authPolicy = {}, bool usePrimaryKey = true) const;
    std::vector<uint8_t> MaterializePublicFromTemplate(const uint8_t* tpm2bPub, size_t availLen, bool usePrimaryKey, uint16_t& outAlg, size_t* outConsumed = nullptr) const;
    std::vector<uint8_t> BuildTpmtPublicEcc(uint32_t attrs, uint16_t scheme) const;
    std::vector<uint8_t> BuildLabSelfSignedCert(bool isRsa);
    void EnsureInit();
    void SeedProfileTpmVreg();
    std::vector<uint8_t> SignWithKey(uint32_t handle, uint16_t algHint, const std::vector<uint8_t>& attestBytes);
};

extern SoftTpmState g_Tpm;

} // namespace TbsTpmDetail
