#include "include/common.h"
#include "api/tbs/tbs_tpm.h"
#include "api/tbs/tbs_tpm_internal.h"
#include "host/config/config.h"

#include <algorithm>
#include <array>
#include <cstring>

namespace TbsTpmDetail {

std::vector<uint8_t> Sha256Bytes(const uint8_t* data, size_t len) {
    std::vector<uint8_t> dig(32, 0);
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (len > 0) BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
            BCryptFinishHash(hHash, dig.data(), 32, 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return dig;
}

std::vector<uint8_t> Sha1Bytes(const uint8_t* data, size_t len) {
    std::vector<uint8_t> dig(20, 0);
    BCRYPT_ALG_HANDLE hAlg = nullptr;
    BCRYPT_HASH_HANDLE hHash = nullptr;
    if (BCryptOpenAlgorithmProvider(&hAlg, BCRYPT_SHA1_ALGORITHM, nullptr, 0) == 0) {
        if (BCryptCreateHash(hAlg, &hHash, nullptr, 0, nullptr, 0, 0) == 0) {
            if (len > 0) BCryptHashData(hHash, (PUCHAR)data, (ULONG)len, 0);
            BCryptFinishHash(hHash, dig.data(), 20, 0);
            BCryptDestroyHash(hHash);
        }
        BCryptCloseAlgorithmProvider(hAlg, 0);
    }
    return dig;
}

std::vector<uint8_t> Tpm2BNameOf(const std::vector<uint8_t>& area) {
    std::vector<uint8_t> out;
    AppendU16BE(out, TPM2_ALG_SHA256);
    auto d = Sha256Bytes(area.data(), area.size());
    out.insert(out.end(), d.begin(), d.end());
    return out;
}

std::vector<uint8_t> HierarchyQnBytes(uint32_t hierarchyHandle) {
    std::vector<uint8_t> qn;
    AppendU32BE(qn, hierarchyHandle);
    return qn;
}

std::vector<uint8_t> ComputeQualifiedNameFromParent(
    const std::vector<uint8_t>& parentQn,
    const std::vector<uint8_t>& childName) {
    std::vector<uint8_t> buf;
    buf.reserve(parentQn.size() + childName.size());
    buf.insert(buf.end(), parentQn.begin(), parentQn.end());
    buf.insert(buf.end(), childName.begin(), childName.end());
    std::vector<uint8_t> qn;
    AppendU16BE(qn, TPM2_ALG_SHA256);
    auto d = Sha256Bytes(buf.data(), buf.size());
    qn.insert(qn.end(), d.begin(), d.end());
    return qn;
}

std::vector<uint8_t> BuildSerializedCertStoreBlob(
    const std::vector<uint8_t>& derCert,
    std::wstring& outThumbUpper) {
    auto sha1 = Sha1Bytes(derCert.data(), derCert.size());
    static const wchar_t kHex[] = L"0123456789ABCDEF";
    outThumbUpper.clear();
    outThumbUpper.reserve(40);
    for (uint8_t b : sha1) {
        outThumbUpper.push_back(kHex[(b >> 4) & 0xF]);
        outThumbUpper.push_back(kHex[b & 0xF]);
    }
    auto pushU32Le = [](std::vector<uint8_t>& dst, uint32_t v) {
        dst.push_back((uint8_t)(v & 0xFFu));
        dst.push_back((uint8_t)((v >> 8) & 0xFFu));
        dst.push_back((uint8_t)((v >> 16) & 0xFFu));
        dst.push_back((uint8_t)((v >> 24) & 0xFFu));
    };
    std::vector<uint8_t> blob;
    // Prop 0x5c (92): 4 bytes (0x800)
    pushU32Le(blob, 0x5Cu);
    pushU32Le(blob, 1u);
    pushU32Le(blob, 4u);
    pushU32Le(blob, 0x800u);
    // Prop 0x03 (CERT_SHA1_HASH_PROP_ID): 20-byte SHA1
    pushU32Le(blob, 0x03u);
    pushU32Le(blob, 1u);
    pushU32Le(blob, 20u);
    blob.insert(blob.end(), sha1.begin(), sha1.end());
    // Prop 0x20 (CERT_CERT_PROP_ID): DER X.509 cert
    pushU32Le(blob, 0x20u);
    pushU32Le(blob, 1u);
    pushU32Le(blob, (uint32_t)derCert.size());
    blob.insert(blob.end(), derCert.begin(), derCert.end());
    return blob;
}

// Minimal DER helpers for building a valid X.509 v3 lab-CA Endorsement Key cert
void DerLen(std::vector<uint8_t>& out, size_t len) {
    if (len < 0x80) {
        out.push_back((uint8_t)len);
    } else if (len <= 0xFF) {
        out.push_back(0x81);
        out.push_back((uint8_t)len);
    } else {
        out.push_back(0x82);
        out.push_back((uint8_t)((len >> 8) & 0xFF));
        out.push_back((uint8_t)(len & 0xFF));
    }
}

std::vector<uint8_t> DerTlv(uint8_t tag, const std::vector<uint8_t>& body) {
    std::vector<uint8_t> out;
    out.push_back(tag);
    DerLen(out, body.size());
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

std::vector<uint8_t> DerUnsignedInt(const uint8_t* bytes, size_t len) {
    std::vector<uint8_t> v;
    size_t i = 0;
    while (i + 1 < len && bytes[i] == 0) i++;
    if (bytes[i] & 0x80) v.push_back(0x00);
    v.insert(v.end(), bytes + i, bytes + len);
    return DerTlv(0x02, v);
}

std::vector<uint8_t> DerBitString(const std::vector<uint8_t>& inner) {
    std::vector<uint8_t> v;
    v.push_back(0x00);
    v.insert(v.end(), inner.begin(), inner.end());
    return DerTlv(0x03, v);
}

namespace {

void WrapTpmResponse(
    uint16_t reqTag,
    uint32_t rc,
    const std::vector<uint32_t>& respHandles,
    const std::vector<uint8_t>& respParams,
    size_t authCount,
    std::vector<uint8_t>& outBuf) {
    outBuf.clear();
    const bool useSessions = (reqTag == TPM2_ST_SESSIONS && rc == TPM2_RC_SUCCESS);
    AppendU16BE(outBuf, useSessions ? TPM2_ST_SESSIONS : TPM2_ST_NO_SESSIONS);
    AppendU32BE(outBuf, 0); // size placeholder
    AppendU32BE(outBuf, rc);
    if (rc == TPM2_RC_SUCCESS) {
        for (uint32_t h : respHandles) AppendU32BE(outBuf, h);
        if (useSessions) {
            AppendU32BE(outBuf, (uint32_t)respParams.size());
        }
        outBuf.insert(outBuf.end(), respParams.begin(), respParams.end());
        if (useSessions) {
            const size_t n = std::max<size_t>(1, authCount);
            for (size_t i = 0; i < n; ++i) {
                // TPMS_AUTH_RESPONSE: empty nonceTPM(2B=0), attrs(1B=0x01 continueSession), empty hmac(2B=0)
                AppendU16BE(outBuf, 0);
                AppendU8(outBuf, 0x01);
                AppendU16BE(outBuf, 0);
            }
        }
    }
    const uint32_t total = (uint32_t)outBuf.size();
    outBuf[2] = (uint8_t)((total >> 24) & 0xFF);
    outBuf[3] = (uint8_t)((total >> 16) & 0xFF);
    outBuf[4] = (uint8_t)((total >> 8) & 0xFF);
    outBuf[5] = (uint8_t)(total & 0xFF);
}

std::vector<uint8_t> BuildNvPublicBytes(uint32_t nvIndex, size_t dataSize) {
    std::vector<uint8_t> nvPub;
    AppendU32BE(nvPub, nvIndex);
    AppendU16BE(nvPub, TPM2_ALG_SHA256);
    // TPMA_NV: OWNERREAD | AUTHREAD | PPREAD | NO_DA | WRITTEN
    AppendU32BE(nvPub, 0x02060002u | 0x20000000u);
    AppendU16BE(nvPub, 0); // authPolicy len = 0
    AppendU16BE(nvPub, (uint16_t)dataSize);
    return nvPub;
}


} // namespace

} // namespace TbsTpmDetail

using namespace TbsTpmDetail;

uint32_t h_Tbsip_Submit_Command(
    PVOID hContext,
    uint32_t Locality,
    uint32_t Priority,
    const uint8_t* pabCommand,
    uint32_t cbCommand,
    uint8_t* pabResult,
    uint32_t* pcbResult) {
    if (KevlarGlobal::DisableTpm) {
        return TBS_E_TPM_NOT_FOUND_CODE;
    }
    const uint8_t* HostCmd = UcPtr(pabCommand);
    uint8_t* HostRes = UcPtr(pabResult);
    uint32_t* HostResLen = UcPtr(pcbResult);

    if (!HostCmd || cbCommand < 10 || !HostRes || !HostResLen) {
        Logger::Log("{RED}[TBS_CMD] bad params cmd=%p cb=%u res=%p rlen=%p{RESET}\n",
            pabCommand, cbCommand, pabResult, pcbResult);
        return TBS_E_BAD_PARAMETER_CODE;
    }

    const uint16_t tag = ReadU16BE(HostCmd);
    const uint32_t size = ReadU32BE(HostCmd + 2);
    const uint32_t cc = ReadU32BE(HostCmd + 6);

    const uint32_t hexLimit = std::min<uint32_t>(cbCommand, 96u);
    std::string hexStr;
    hexStr.reserve(hexLimit * 2);
    static const char kHex[] = "0123456789abcdef";
    for (uint32_t i = 0; i < hexLimit; ++i) {
        hexStr.push_back(kHex[(HostCmd[i] >> 4) & 0xF]);
        hexStr.push_back(kHex[HostCmd[i] & 0xF]);
    }
    Logger::Log("{CYN}[TBS_CMD] ctx=%p loc=%u pri=%u tag=0x%04x cc=0x%08x len=%u (hdrSz=%u) hex=%s{RESET}\n",
        hContext, Locality, Priority, tag, cc, cbCommand, size, hexStr.c_str());

    std::vector<uint32_t> respHandles;
    std::vector<uint8_t> respParams;
    uint32_t rc = TPM2_RC_SUCCESS;
    size_t authCount = (tag == TPM2_ST_SESSIONS) ? 1 : 0;

    // Count request handles by CC per TPM 2.0 Library Spec Part 3
    size_t reqHandleCnt = 0;
    switch (cc) {
    case TPM2_CC_CREATE_PRIMARY:
    case TPM2_CC_READ_PUBLIC:
    case TPM2_CC_CREATE:
    case TPM2_CC_LOAD:
    case TPM2_CC_QUOTE:
    case TPM2_CC_NV_READ_PUBLIC:
        reqHandleCnt = 1;
        break;
    case TPM2_CC_NV_READ:
    case TPM2_CC_EVICT_CONTROL:
    case TPM2_CC_ACTIVATE_CRED:
    case TPM2_CC_CERTIFY:
    case TPM2_CC_START_AUTH_SESS:
    case TPM2_CC_POLICY_SECRET:
        reqHandleCnt = 2;
        break;
    default:
        reqHandleCnt = 0;
        break;
    }

    std::vector<uint32_t> reqHandles;
    size_t off = 10;
    for (size_t i = 0; i < reqHandleCnt && off + 4 <= cbCommand; ++i) {
        reqHandles.push_back(ReadU32BE(HostCmd + off));
        off += 4;
    }
    if (tag == TPM2_ST_SESSIONS && off + 4 <= cbCommand) {
        const uint32_t authSize = ReadU32BE(HostCmd + off);
        off += 4;
        if (off + authSize <= cbCommand) off += authSize;
    }
    const uint8_t* pArea = (off <= cbCommand) ? (HostCmd + off) : (HostCmd + cbCommand);
    const size_t pLen = (off <= cbCommand) ? (cbCommand - off) : 0;

    {
        std::lock_guard<std::mutex> lk(g_Tpm.mu);
        g_Tpm.EnsureInit();

        switch (cc) {
        case TPM2_CC_GET_CAPABILITY: {
            if (pLen < 12) { rc = TPM2_RC_COMMAND_CODE; break; }
            const uint32_t cap = ReadU32BE(pArea);
            const uint32_t prop = ReadU32BE(pArea + 4);
            const uint32_t propCount = std::min<uint32_t>(ReadU32BE(pArea + 8), 64u);
            AppendU8(respParams, 0); // moreData = NO
            AppendU32BE(respParams, cap);
            if (cap == 0x00000006u) { // TPM2_CAP_TPM_PROPERTIES
                const std::array<std::pair<uint32_t, uint32_t>, 15> props{{
                    {0x100u, 0x322E3000u}, // PT_FAMILY_INDICATOR "2.0\0"
                    {0x101u, 0u},          // PT_LEVEL
                    {0x102u, 159u},        // PT_REVISION
                    {0x105u, g_Tpm.tpmManufacturerBe}, // PT_MANUFACTURER ("AMD " or "INTC")
                    {0x106u, g_Tpm.vendorStr1},
                    {0x107u, g_Tpm.vendorStr2},
                    {0x108u, g_Tpm.vendorStr3},
                    {0x10Bu, g_Tpm.fwVer1}, // PT_FIRMWARE_VERSION_1
                    {0x10Cu, g_Tpm.fwVer2}, // PT_FIRMWARE_VERSION_2
                    {0x11Bu, 24u},         // PT_PCR_COUNT
                    {0x11Fu, 32u},         // PT_MAX_DIGEST
                    {0x120u, 1024u},
                    {0x12Cu, 1024u},       // TPM_PT_NV_BUFFER_MAX
                    {0x200u, 1u},          // TPM_PT_PERMANENT
                    {0x20Eu, 64u},         // TPM_PT_ACTIVE_SESSIONS_MAX
                }};
                std::vector<std::pair<uint32_t, uint32_t>> matched;
                for (const auto& kv : props) {
                    if (kv.first >= prop && matched.size() < propCount) matched.push_back(kv);
                }
                AppendU32BE(respParams, (uint32_t)matched.size());
                for (const auto& kv : matched) {
                    AppendU32BE(respParams, kv.first);
                    AppendU32BE(respParams, kv.second);
                }
            } else if (cap == 0x00000001u) { // TPM2_CAP_HANDLES
                std::vector<uint32_t> hs;
                const uint32_t hi = prop & 0xFF000000u;
                if (hi == 0x01000000u) {
                    if (NV_RSA_EK_CERT >= prop) hs.push_back(NV_RSA_EK_CERT);
                    if (NV_ECC_EK_CERT >= prop) hs.push_back(NV_ECC_EK_CERT);
                } else if (hi == 0x81000000u) {
                    for (const auto& kv : g_Tpm.keys) {
                        if ((kv.first & 0xFF000000u) == 0x81000000u && kv.first >= prop) {
                            hs.push_back(kv.first);
                        }
                    }
                    std::sort(hs.begin(), hs.end());
                }
                if (hs.size() > propCount) hs.resize(propCount);
                AppendU32BE(respParams, (uint32_t)hs.size());
                for (uint32_t h : hs) AppendU32BE(respParams, h);
            } else if (cap == 0x00000005u) { // TPM2_CAP_PCRS
                AppendU32BE(respParams, 1u); // count
                AppendU16BE(respParams, TPM2_ALG_SHA256);
                AppendU8(respParams, 3);
                AppendU8(respParams, 0xFF);
                AppendU8(respParams, 0xFF);
                AppendU8(respParams, 0xFF);
            } else {
                AppendU32BE(respParams, 0u);
            }
            break;
        }
        case TPM2_CC_NV_READ_PUBLIC: {
            if (reqHandles.empty()) { rc = TPM2_RC_HANDLE; break; }
            const uint32_t nvIdx = reqHandles[0];
            const std::vector<uint8_t>* certPtr = nullptr;
            if (nvIdx == NV_RSA_EK_CERT) certPtr = &g_Tpm.rsaEkCertDer;
            else if (nvIdx == NV_ECC_EK_CERT) certPtr = &g_Tpm.eccEkCertDer;
            if (!certPtr) { rc = TPM2_RC_HANDLE; break; }
            auto nvPub = BuildNvPublicBytes(nvIdx, certPtr->size());
            auto nvName = Tpm2BNameOf(nvPub);
            Append2BVec(respParams, nvPub);
            Append2BVec(respParams, nvName);
            break;
        }
        case TPM2_CC_NV_READ: {
            if (reqHandles.size() < 2 || pLen < 4) { rc = TPM2_RC_HANDLE; break; }
            const uint32_t nvIdx = reqHandles[1];
            const std::vector<uint8_t>* certPtr = nullptr;
            if (nvIdx == NV_RSA_EK_CERT) certPtr = &g_Tpm.rsaEkCertDer;
            else if (nvIdx == NV_ECC_EK_CERT) certPtr = &g_Tpm.eccEkCertDer;
            if (!certPtr) { rc = TPM2_RC_HANDLE; break; }
            const uint16_t rdSz = ReadU16BE(pArea);
            const uint16_t rdOff = ReadU16BE(pArea + 2);
            if (rdOff >= certPtr->size()) {
                AppendU16BE(respParams, 0);
            } else {
                const size_t avail = std::min<size_t>(rdSz, certPtr->size() - rdOff);
                Append2B(respParams, certPtr->data() + rdOff, avail);
            }
            break;
        }
        case TPM2_CC_START_AUTH_SESS: {
            const uint32_t sh = g_Tpm.nextSession++;
            respHandles.push_back(sh);
            std::vector<uint8_t> nonce(32, 0);
            if (BCryptGenRandom(nullptr, nonce.data(), (ULONG)nonce.size(), BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0) {
                for (size_t i = 0; i < nonce.size(); ++i) nonce[i] = (uint8_t)(sh + i);
            }
            Append2BVec(respParams, nonce);
            break;
        }
        case TPM2_CC_CREATE_PRIMARY: {
            size_t cur = 0;
            if (cur + 2 <= pLen) {
                const uint16_t sensSz = ReadU16BE(pArea + cur);
                cur += 2 + sensSz;
            }
            StoredTpmKey k;
            k.handle = g_Tpm.nextTransient++;
            k.publicArea = g_Tpm.MaterializePublicFromTemplate(
                (cur < pLen) ? (pArea + cur) : nullptr,
                (cur < pLen) ? (pLen - cur) : 0u,
                true, k.alg);
            k.name = Tpm2BNameOf(k.publicArea);
            const uint32_t hier = reqHandles.empty() ? 0x4000000Bu : reqHandles[0];
            k.qualifiedName = ComputeQualifiedNameFromParent(HierarchyQnBytes(hier), k.name);
            k.hKey = (k.alg == TPM2_ALG_RSA) ? g_Tpm.hRsaEkKey : g_Tpm.hEccKey;
            g_Tpm.keys[k.handle] = k;

            respHandles.push_back(k.handle);
            Append2BVec(respParams, k.publicArea);
            std::vector<uint8_t> cdata(36, 0);
            Append2BVec(respParams, cdata); // creationData
            std::vector<uint8_t> chash = Sha256Bytes(cdata.data(), cdata.size());
            Append2BVec(respParams, chash); // creationHash
            AppendU16BE(respParams, TPM2_ST_CREATION);
            AppendU32BE(respParams, hier); // hierarchy
            std::vector<uint8_t> tkDig(32, 0x42);
            Append2BVec(respParams, tkDig);
            Append2BVec(respParams, k.name);
            break;
        }
        case TPM2_CC_READ_PUBLIC: {
            if (reqHandles.empty()) { rc = TPM2_RC_HANDLE; break; }
            const uint32_t kh = reqHandles[0];
            auto it = g_Tpm.keys.find(kh);
            if (it == g_Tpm.keys.end()) {
                rc = TPM2_RC_HANDLE;
                break;
            }
            Append2BVec(respParams, it->second.publicArea);
            Append2BVec(respParams, it->second.name);
            Append2BVec(respParams, it->second.qualifiedName);
            break;
        }
        case TPM2_CC_CREATE: {
            size_t cur = 0;
            if (cur + 2 <= pLen) {
                const uint16_t sensSz = ReadU16BE(pArea + cur);
                cur += 2 + sensSz;
            }
            uint16_t createdAlg = TPM2_ALG_RSA;
            auto pubArea = g_Tpm.MaterializePublicFromTemplate(
                (cur < pLen) ? (pArea + cur) : nullptr,
                (cur < pLen) ? (pLen - cur) : 0u,
                false, createdAlg);
            g_Tpm.lastCreatedPublic = pubArea;
            g_Tpm.lastCreatedAlg = createdAlg;
            std::vector<uint8_t> priv(64, 0x77);
            Append2BVec(respParams, priv);
            Append2BVec(respParams, pubArea);
            std::vector<uint8_t> cdata(36, 0);
            Append2BVec(respParams, cdata);
            std::vector<uint8_t> chash = Sha256Bytes(cdata.data(), cdata.size());
            Append2BVec(respParams, chash);
            AppendU16BE(respParams, TPM2_ST_CREATION);
            AppendU32BE(respParams, 0x40000001u);
            std::vector<uint8_t> tkDig(32, 0x24);
            Append2BVec(respParams, tkDig);
            break;
        }
        case TPM2_CC_LOAD: {
            size_t cur = 0;
            if (cur + 2 <= pLen) {
                const uint16_t privSz = ReadU16BE(pArea + cur);
                cur += 2 + privSz;
            }
            StoredTpmKey k;
            k.handle = g_Tpm.nextTransient++;
            if (cur < pLen) {
                k.publicArea = g_Tpm.MaterializePublicFromTemplate(pArea + cur, pLen - cur, false, k.alg);
            } else if (!g_Tpm.lastCreatedPublic.empty()) {
                k.publicArea = g_Tpm.lastCreatedPublic;
                k.alg = g_Tpm.lastCreatedAlg;
            } else {
                k.alg = TPM2_ALG_RSA;
                k.publicArea = g_Tpm.BuildTpmtPublicRsa(0x00050472u, TPM2_ALG_RSASSA, {}, false);
            }
            k.name = Tpm2BNameOf(k.publicArea);
            std::vector<uint8_t> parentQn = HierarchyQnBytes(0x4000000Bu);
            if (!reqHandles.empty()) {
                auto pit = g_Tpm.keys.find(reqHandles[0]);
                if (pit != g_Tpm.keys.end() && !pit->second.qualifiedName.empty()) {
                    parentQn = pit->second.qualifiedName;
                }
            }
            k.qualifiedName = ComputeQualifiedNameFromParent(parentQn, k.name);
            k.hKey = (k.alg == TPM2_ALG_RSA) ? g_Tpm.hRsaAkKey : g_Tpm.hEccKey;
            g_Tpm.keys[k.handle] = k;
            respHandles.push_back(k.handle);
            Append2BVec(respParams, k.name);
            break;
        }
        case TPM2_CC_QUOTE: {
            if (reqHandles.empty()) { rc = TPM2_RC_HANDLE; break; }
            std::vector<uint8_t> nonce;
            std::vector<uint8_t> pcrSelBytes;
            size_t cur = 0;
            if (cur + 2 <= pLen) {
                const uint16_t qLen = ReadU16BE(pArea + cur);
                cur += 2;
                if (cur + qLen <= pLen) {
                    nonce.assign(pArea + cur, pArea + cur + qLen);
                    cur += qLen;
                }
            }
            if (cur + 2 <= pLen) {
                const uint16_t sigAlg = ReadU16BE(pArea + cur);
                cur += 2;
                if (sigAlg != TPM2_ALG_NULL && cur + 2 <= pLen) cur += 2;
            }
            if (cur < pLen) pcrSelBytes.assign(pArea + cur, pArea + pLen);
            if (pcrSelBytes.empty()) {
                AppendU32BE(pcrSelBytes, 1u);
                AppendU16BE(pcrSelBytes, TPM2_ALG_SHA256);
                AppendU8(pcrSelBytes, 3);
                AppendU8(pcrSelBytes, 0xFF); AppendU8(pcrSelBytes, 0x00); AppendU8(pcrSelBytes, 0x00);
            }
            std::vector<uint8_t> attest;
            AppendU32BE(attest, TPM2_GENERATED_VAL);
            AppendU16BE(attest, TPM2_ST_ATTEST_QUOTE);
            const uint32_t kh = reqHandles[0];
            auto it = g_Tpm.keys.find(kh);
            std::vector<uint8_t> qsigner = (it != g_Tpm.keys.end()) ? it->second.name : Tpm2BNameOf({0x01});
            Append2BVec(attest, qsigner);
            Append2BVec(attest, nonce);
            AppendU64BE(attest, 1000ULL);
            AppendU32BE(attest, 1u);
            AppendU32BE(attest, 0u);
            AppendU8(attest, 1u);
            AppendU64BE(attest, 0x0003005E00010005ULL);
            attest.insert(attest.end(), pcrSelBytes.begin(), pcrSelBytes.end());
            auto pcrDig = Sha256Bytes((const uint8_t*)"KEVLAR-PCRS", 11);
            Append2BVec(attest, pcrDig);

            auto sig = g_Tpm.SignWithKey(kh, TPM2_ALG_ECC, attest);
            Append2BVec(respParams, attest);
            respParams.insert(respParams.end(), sig.begin(), sig.end());
            break;
        }
        case TPM2_CC_CERTIFY: {
            if (reqHandles.size() < 2) { rc = TPM2_RC_HANDLE; break; }
            std::vector<uint8_t> nonce;
            if (pLen >= 2) {
                const uint16_t ql = ReadU16BE(pArea);
                if (2 + ql <= pLen) nonce.assign(pArea + 2, pArea + 2 + ql);
            }
            std::vector<uint8_t> attest;
            AppendU32BE(attest, TPM2_GENERATED_VAL);
            AppendU16BE(attest, TPM2_ST_ATTEST_CERTIFY);
            const uint32_t kh = reqHandles[1];
            auto it = g_Tpm.keys.find(kh);
            std::vector<uint8_t> qsigner = (it != g_Tpm.keys.end()) ? it->second.name : Tpm2BNameOf({0x02});
            Append2BVec(attest, qsigner);
            Append2BVec(attest, nonce);
            AppendU64BE(attest, 1000ULL);
            AppendU32BE(attest, 1u);
            AppendU32BE(attest, 0u);
            AppendU8(attest, 1u);
            AppendU64BE(attest, 0x0003005E00010005ULL);
            Append2BVec(attest, qsigner);
            Append2BVec(attest, qsigner);
            auto sig = g_Tpm.SignWithKey(kh, TPM2_ALG_ECC, attest);
            Append2BVec(respParams, attest);
            respParams.insert(respParams.end(), sig.begin(), sig.end());
            break;
        }
        case TPM2_CC_PCR_READ: {
            AppendU32BE(respParams, g_Tpm.pcrUpdateCounter);
            if (pLen > 0) {
                respParams.insert(respParams.end(), pArea, pArea + pLen);
            } else {
                AppendU32BE(respParams, 1u);
                AppendU16BE(respParams, TPM2_ALG_SHA256);
                AppendU8(respParams, 3);
                AppendU8(respParams, 0x01); AppendU8(respParams, 0); AppendU8(respParams, 0);
            }
            AppendU32BE(respParams, 1u); // count
            auto d = Sha256Bytes((const uint8_t*)"PCR0", 4);
            Append2BVec(respParams, d);
            break;
        }
        case TPM2_CC_ACTIVATE_CRED: {
            std::vector<uint8_t> sec(16, 0x6B);
            Append2BVec(respParams, sec);
            break;
        }
        case TPM2_CC_POLICY_SECRET: {
            if (reqHandles.size() < 2) { rc = TPM2_RC_HANDLE; break; }
            AppendU16BE(respParams, 0u);          // TPM2B_TIMEOUT (empty)
            AppendU16BE(respParams, 0x8023u);     // TPM2_ST_AUTH_SECRET
            AppendU32BE(respParams, reqHandles[0]); // hierarchy
            std::vector<uint8_t> dig(32, 0x51u);
            Append2BVec(respParams, dig);         // TPM2B_DIGEST
            break;
        }
        case TPM2_CC_EVICT_CONTROL: {
            if (reqHandles.size() >= 2 && pLen >= 4) {
                const uint32_t objH = reqHandles[1];
                const uint32_t persH = ReadU32BE(pArea);
                if (objH == persH) {
                    g_Tpm.keys.erase(persH);
                } else {
                    auto it = g_Tpm.keys.find(objH);
                    if (it != g_Tpm.keys.end()) {
                        StoredTpmKey persisted = it->second;
                        persisted.handle = persH;
                        g_Tpm.keys[persH] = std::move(persisted);
                        Logger::Log("{GRN}[TBS] EvictControl persisted 0x%08x -> 0x%08x (alg=0x%x){RESET}\n",
                            objH, persH, persisted.alg);
                    } else {
                        rc = TPM2_RC_HANDLE;
                    }
                }
            }
            break;
        }
        case TPM2_CC_FLUSH_CONTEXT: {
            if (reqHandles.empty() && pLen >= 4) {
                const uint32_t fh = ReadU32BE(pArea);
                if ((fh & 0xFF000000u) == 0x80000000u) g_Tpm.keys.erase(fh);
            }
            rc = TPM2_RC_SUCCESS;
            break;
        }
        default:
            Logger::Log("{YEL}[TBS_CMD] unhandled TPM2_CC=0x%08x -> TPM2_RC_COMMAND_CODE{RESET}\n", cc);
            rc = TPM2_RC_COMMAND_CODE;
            break;
        }
    }

    std::vector<uint8_t> outFrame;
    WrapTpmResponse(tag, rc, respHandles, respParams, authCount, outFrame);

    const uint32_t outCap = *HostResLen;
    if (outCap < outFrame.size()) {
        *HostResLen = (uint32_t)outFrame.size();
        Logger::Log("{RED}[TBS_RSP] cc=0x%08x buffer too small (%u < %zu){RESET}\n", cc, outCap, outFrame.size());
        return TBS_E_INSUFFICIENT_BUFFER_CODE;
    }
    memcpy(HostRes, outFrame.data(), outFrame.size());
    *HostResLen = (uint32_t)outFrame.size();
    Logger::Log("{GRN}[TBS_RSP] cc=0x%08x rc=0x%08x handles=%zu params=%zu frame=%u{RESET}\n",
        cc, rc, respHandles.size(), respParams.size(), *HostResLen);
    return TBS_SUCCESS_CODE;
}
