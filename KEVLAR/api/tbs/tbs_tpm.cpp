#include "include/common.h"
#include "api/tbs/tbs_tpm.h"
#include "api/tbs/tbs_tpm_internal.h"
#include "core/registry/virtual_fs.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

#include <algorithm>
#include <cstring>
#include <filesystem>

#pragma comment(lib, "bcrypt.lib")

namespace TbsTpmDetail {

SoftTpmState g_Tpm;

std::vector<uint8_t> SoftTpmState::BuildTcgEkAuthPolicy() {
    return {
        0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xB3, 0xF8,
        0x1A, 0x90, 0xCC, 0x8D, 0x46, 0xA5, 0xD7, 0x24,
        0xFD, 0x52, 0xD7, 0x6E, 0x06, 0x52, 0x0B, 0x64,
        0xF2, 0xA1, 0xDA, 0x1B, 0x33, 0x14, 0x69, 0xAA
    };
}

std::vector<uint8_t> SoftTpmState::BuildTpmtPublicRsa(
    uint32_t attrs,
    uint16_t scheme,
    const std::vector<uint8_t>& authPolicy,
    bool usePrimaryKey) const {
    std::vector<uint8_t> p;
    AppendU16BE(p, TPM2_ALG_RSA);
    AppendU16BE(p, TPM2_ALG_SHA256);
    AppendU32BE(p, attrs);
    Append2BVec(p, authPolicy);
    // TPMS_RSA_PARMS: symmetric=AES128CFB(or NULL), scheme, keyBits=2048, exponent=0(65537)
    if (scheme == TPM2_ALG_NULL) {
        AppendU16BE(p, TPM2_ALG_AES);
        AppendU16BE(p, 128);
        AppendU16BE(p, 0x0043); // CFB
        AppendU16BE(p, TPM2_ALG_NULL);
    } else {
        AppendU16BE(p, TPM2_ALG_NULL);
        AppendU16BE(p, scheme);
        AppendU16BE(p, TPM2_ALG_SHA256);
    }
    AppendU16BE(p, 2048);
    AppendU32BE(p, 0);
    Append2BVec(p, usePrimaryKey ? rsaModulus : rsaAkModulus);
    return p;
}

std::vector<uint8_t> SoftTpmState::MaterializePublicFromTemplate(
    const uint8_t* tpm2bPub,
    size_t availLen,
    bool usePrimaryKey,
    uint16_t& outAlg,
    size_t* outConsumed) const {
    if (!tpm2bPub || availLen < 2) {
        outAlg = usePrimaryKey ? TPM2_ALG_RSA : TPM2_ALG_ECC;
        return usePrimaryKey
            ? BuildTpmtPublicRsa(0x000300B2u, TPM2_ALG_NULL, BuildTcgEkAuthPolicy(), true)
            : BuildTpmtPublicRsa(0x00050472u, TPM2_ALG_RSASSA, {}, false);
    }
    const uint16_t pubSz = ReadU16BE(tpm2bPub);
    if (outConsumed) *outConsumed = std::min<size_t>(availLen, 2u + pubSz);
    if (2u + pubSz > availLen || pubSz < 14u) {
        outAlg = TPM2_ALG_RSA;
        return BuildTpmtPublicRsa(
            usePrimaryKey ? 0x000300B2u : 0x00050472u,
            usePrimaryKey ? TPM2_ALG_NULL : TPM2_ALG_RSASSA,
            usePrimaryKey ? BuildTcgEkAuthPolicy() : std::vector<uint8_t>{},
            usePrimaryKey);
    }
    const uint8_t* body = tpm2bPub + 2;
    const uint16_t type = ReadU16BE(body + 0);
    const uint16_t polLen = ReadU16BE(body + 8);
    size_t off = 10u + polLen;
    if (off + 4u > pubSz) {
        outAlg = TPM2_ALG_RSA;
        return BuildTpmtPublicRsa(0x00050472u, TPM2_ALG_RSASSA, {}, usePrimaryKey);
    }
    if (type == TPM2_ALG_RSA) {
        size_t parmsOff = off;
        const uint16_t symAlg = ReadU16BE(body + off);
        off += 2u;
        if (symAlg == TPM2_ALG_AES) {
            off += 4u; // keyBits + mode
        } else if (symAlg != TPM2_ALG_NULL) {
            off = pubSz;
        }
        if (off + 2u <= pubSz) {
            const uint16_t scheme = ReadU16BE(body + off);
            off += 2u;
            if (scheme != TPM2_ALG_NULL) {
                off += 2u; // hashAlg
                if (scheme == 0x0016u /* RSAPSS */) {
                    // scheme details only 2B hashAlg in TPMT_RSA_SCHEME
                }
            }
        }
        if (off + 6u <= pubSz) {
            off += 6u; // keyBits (2B) + exponent (4B)
            std::vector<uint8_t> out(body, body + off);
            Append2BVec(out, usePrimaryKey ? rsaModulus : rsaAkModulus);
            outAlg = TPM2_ALG_RSA;
            return out;
        }
        (void)parmsOff;
        outAlg = TPM2_ALG_RSA;
        const uint32_t attrs = ReadU32BE(body + 4);
        std::vector<uint8_t> pol(body + 10, body + 10 + polLen);
        return BuildTpmtPublicRsa(attrs, usePrimaryKey ? TPM2_ALG_NULL : TPM2_ALG_RSASSA, pol, usePrimaryKey);
    }
    if (type == TPM2_ALG_ECC) {
        // TPMS_ECC_PARMS: sym(2B [+4B if AES]), scheme(2B [+2B]), curveId(2B), kdf(2B [+2B])
        const uint16_t symAlg = ReadU16BE(body + off);
        off += 2u;
        if (symAlg == TPM2_ALG_AES) off += 4u;
        if (off + 2u <= pubSz) {
            const uint16_t scheme = ReadU16BE(body + off);
            off += 2u;
            if (scheme != TPM2_ALG_NULL) off += 2u;
        }
        if (off + 4u <= pubSz) {
            off += 2u; // curveId
            const uint16_t kdf = ReadU16BE(body + off);
            off += 2u;
            if (kdf != TPM2_ALG_NULL && off + 2u <= pubSz) off += 2u;
            if (off <= pubSz) {
                std::vector<uint8_t> out(body, body + off);
                Append2BVec(out, eccX);
                Append2BVec(out, eccY);
                outAlg = TPM2_ALG_ECC;
                return out;
            }
        }
        outAlg = TPM2_ALG_ECC;
        return BuildTpmtPublicEcc(0x00050072u, TPM2_ALG_ECDSA);
    }
    outAlg = TPM2_ALG_RSA;
    return BuildTpmtPublicRsa(0x00050472u, TPM2_ALG_RSASSA, {}, usePrimaryKey);
}

std::vector<uint8_t> SoftTpmState::BuildTpmtPublicEcc(uint32_t attrs, uint16_t scheme) const {
    std::vector<uint8_t> p;
    AppendU16BE(p, TPM2_ALG_ECC);
    AppendU16BE(p, TPM2_ALG_SHA256);
    AppendU32BE(p, attrs);
    AppendU16BE(p, 0); // authPolicy len = 0
    AppendU16BE(p, TPM2_ALG_NULL); // symmetric
    AppendU16BE(p, scheme);
    if (scheme != TPM2_ALG_NULL) AppendU16BE(p, TPM2_ALG_SHA256);
    AppendU16BE(p, TPM2_ECC_NIST_P256);
    AppendU16BE(p, TPM2_ALG_NULL); // kdf
    Append2BVec(p, eccX);
    Append2BVec(p, eccY);
    return p;
}

std::vector<uint8_t> SoftTpmState::BuildLabSelfSignedCert(bool isRsa) {
    // OID bytes
    const std::vector<uint8_t> oidSha256WithRsa{0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00};
    const std::vector<uint8_t> oidRsaEnc{0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01, 0x05, 0x00};
    const std::vector<uint8_t> oidEcPubKey{0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                                            0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07};
    const std::vector<uint8_t> oidCn{0x06, 0x03, 0x55, 0x04, 0x03};
    const std::string& cnStr = certCn;
    std::vector<uint8_t> atv;
    atv.insert(atv.end(), oidCn.begin(), oidCn.end());
    auto cnTlv = DerTlv(0x0C, std::vector<uint8_t>(cnStr.begin(), cnStr.end()));
    atv.insert(atv.end(), cnTlv.begin(), cnTlv.end());
    auto rdn = DerTlv(0x31, DerTlv(0x30, atv));
    auto nameSeq = DerTlv(0x30, rdn);

    const std::vector<uint8_t> verTag = DerTlv(0xA0, std::vector<uint8_t>{0x02, 0x01, 0x02});
    const uint8_t serByte = isRsa ? 0x01 : 0x02;
    const auto serial = DerTlv(0x02, std::vector<uint8_t>{serByte});
    const auto sigAlgSeq = DerTlv(0x30, oidSha256WithRsa);
    const char* t0 = "250101000000Z";
    const char* t1 = "350101000000Z";
    std::vector<uint8_t> valBody;
    auto dt0 = DerTlv(0x17, std::vector<uint8_t>(t0, t0 + std::strlen(t0)));
    auto dt1 = DerTlv(0x17, std::vector<uint8_t>(t1, t1 + std::strlen(t1)));
    valBody.insert(valBody.end(), dt0.begin(), dt0.end());
    valBody.insert(valBody.end(), dt1.begin(), dt1.end());
    auto validity = DerTlv(0x30, valBody);

    std::vector<uint8_t> spki;
    std::vector<uint8_t> spkiKeyInner;
    if (isRsa) {
        std::vector<uint8_t> rsaPub;
        auto modInt = DerUnsignedInt(rsaModulus.data(), rsaModulus.size());
        const uint8_t expBytes[3] = {0x01, 0x00, 0x01};
        auto expInt = DerUnsignedInt(expBytes, 3);
        rsaPub.insert(rsaPub.end(), modInt.begin(), modInt.end());
        rsaPub.insert(rsaPub.end(), expInt.begin(), expInt.end());
        spkiKeyInner = DerTlv(0x30, rsaPub);
        auto algSeq = DerTlv(0x30, oidRsaEnc);
        auto bs = DerBitString(spkiKeyInner);
        std::vector<uint8_t> spkiBody = algSeq;
        spkiBody.insert(spkiBody.end(), bs.begin(), bs.end());
        spki = DerTlv(0x30, spkiBody);
    } else {
        spkiKeyInner.push_back(0x04);
        spkiKeyInner.insert(spkiKeyInner.end(), eccX.begin(), eccX.end());
        spkiKeyInner.insert(spkiKeyInner.end(), eccY.begin(), eccY.end());
        auto algSeq = DerTlv(0x30, oidEcPubKey);
        auto bs = DerBitString(spkiKeyInner);
        std::vector<uint8_t> spkiBody = algSeq;
        spkiBody.insert(spkiBody.end(), bs.begin(), bs.end());
        spki = DerTlv(0x30, spkiBody);
    }

    // Standard TCG EK Credential Profile X.509 v3 extensions
    auto BuildExtension = [](const std::vector<uint8_t>& oidTlv, bool critical, const std::vector<uint8_t>& innerDer) {
        std::vector<uint8_t> body = oidTlv;
        if (critical) {
            body.push_back(0x01); body.push_back(0x01); body.push_back(0xFF);
        }
        auto oct = DerTlv(0x04, innerDer);
        body.insert(body.end(), oct.begin(), oct.end());
        return DerTlv(0x30, body);
    };
    std::vector<uint8_t> extList;
    // 2.5.29.15 KeyUsage (critical): RSA=keyEncipherment(0x20, unused=5), ECC=keyAgreement(0x08, unused=3)
    {
        const std::vector<uint8_t> oidKu{0x06, 0x03, 0x55, 0x1D, 0x0F};
        const std::vector<uint8_t> kuBits = isRsa ? std::vector<uint8_t>{0x03, 0x02, 0x05, 0x20}
                                                  : std::vector<uint8_t>{0x03, 0x02, 0x03, 0x08};
        auto e = BuildExtension(oidKu, true, kuBits);
        extList.insert(extList.end(), e.begin(), e.end());
    }
    // 2.5.29.19 BasicConstraints (critical): CA=FALSE (empty SEQUENCE)
    {
        const std::vector<uint8_t> oidBc{0x06, 0x03, 0x55, 0x1D, 0x13};
        auto e = BuildExtension(oidBc, true, DerTlv(0x30, {}));
        extList.insert(extList.end(), e.begin(), e.end());
    }
    // 2.5.29.37 ExtKeyUsage: tcg-kp-EKCertificate (2.23.133.8.1)
    {
        const std::vector<uint8_t> oidEku{0x06, 0x03, 0x55, 0x1D, 0x25};
        const std::vector<uint8_t> ekOid{0x06, 0x05, 0x67, 0x81, 0x05, 0x08, 0x01};
        auto e = BuildExtension(oidEku, false, DerTlv(0x30, ekOid));
        extList.insert(extList.end(), e.begin(), e.end());
    }
    // 2.5.29.14 SubjectKeyIdentifier: 20-byte SHA1(SPKI public key bytes)
    {
        const std::vector<uint8_t> oidSki{0x06, 0x03, 0x55, 0x1D, 0x0E};
        auto skiHash = Sha1Bytes(spkiKeyInner.data(), spkiKeyInner.size());
        auto e = BuildExtension(oidSki, false, DerTlv(0x04, skiHash));
        extList.insert(extList.end(), e.begin(), e.end());
    }
    auto extsTag = DerTlv(0xA3, DerTlv(0x30, extList));

    std::vector<uint8_t> tbsBody;
    tbsBody.insert(tbsBody.end(), verTag.begin(), verTag.end());
    tbsBody.insert(tbsBody.end(), serial.begin(), serial.end());
    tbsBody.insert(tbsBody.end(), sigAlgSeq.begin(), sigAlgSeq.end());
    tbsBody.insert(tbsBody.end(), nameSeq.begin(), nameSeq.end());
    tbsBody.insert(tbsBody.end(), validity.begin(), validity.end());
    tbsBody.insert(tbsBody.end(), nameSeq.begin(), nameSeq.end());
    tbsBody.insert(tbsBody.end(), spki.begin(), spki.end());
    tbsBody.insert(tbsBody.end(), extsTag.begin(), extsTag.end());
    auto tbs = DerTlv(0x30, tbsBody);

    auto dig = Sha256Bytes(tbs.data(), tbs.size());
    std::vector<uint8_t> sig(256, 0);
    BCRYPT_PKCS1_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM};
    ULONG sigLen = 0;
    if (hRsaEkKey) {
        BCryptSignHash(hRsaEkKey, &pad, dig.data(), 32, sig.data(), (ULONG)sig.size(), &sigLen, BCRYPT_PAD_PKCS1);
    }
    sig.resize(sigLen ? sigLen : 256);

    std::vector<uint8_t> certBody = tbs;
    certBody.insert(certBody.end(), sigAlgSeq.begin(), sigAlgSeq.end());
    auto sigBs = DerBitString(sig);
    certBody.insert(certBody.end(), sigBs.begin(), sigBs.end());
    return DerTlv(0x30, certBody);
}

void SoftTpmState::EnsureInit() {
    if (initialized) return;
    initialized = true;

    const auto prof = KevlarTelemetry::GetProfileSnapshot();
    std::string vend = prof.CpuVendor;
    if (vend.empty()) vend = prof.CpuBrand;
    const bool isIntel = (vend.find("Intel") != std::string::npos || vend.find("INTEL") != std::string::npos) &&
                         (vend.find("AMD") == std::string::npos);
    if (isIntel) {
        tpmManufacturerBe = 0x494E5443u; // "INTC"
        vendorStr1 = 0x494E5443u;        // "INTC"
        vendorStr2 = 0x50545420u;        // "PTT "
        fwVer1 = 0x02580000u;
        fwVer2 = 0x00030001u;
        certCn = "Intel PTT Endorsement Key";
    } else {
        tpmManufacturerBe = 0x414D4420u; // "AMD "
        vendorStr1 = 0x414D4420u;        // "AMD "
        vendorStr2 = 0x6654504Du;        // "fTPM"
        fwVer1 = 0x0003005Eu;
        fwVer2 = 0x00010005u;
        certCn = "AMD fTPM Endorsement Key";
    }

    BCryptOpenAlgorithmProvider(&hRsaAlg, BCRYPT_RSA_ALGORITHM, nullptr, 0);
    auto GenRsa2048 = [&](BCRYPT_KEY_HANDLE& outKey, std::vector<uint8_t>& outMod, std::vector<uint8_t>& outPubBlob, uint8_t fillByte) {
        if (hRsaAlg && BCryptGenerateKeyPair(hRsaAlg, &outKey, 2048, 0) == 0) {
            BCryptFinalizeKeyPair(outKey, 0);
            ULONG cb = 0;
            if (BCryptExportKey(outKey, nullptr, BCRYPT_RSAPUBLIC_BLOB, nullptr, 0, &cb, 0) == 0 && cb >= sizeof(BCRYPT_RSAKEY_BLOB)) {
                std::vector<uint8_t> blob(cb);
                if (BCryptExportKey(outKey, nullptr, BCRYPT_RSAPUBLIC_BLOB, blob.data(), cb, &cb, 0) == 0) {
                    outPubBlob = blob;
                    const auto* hdr = (const BCRYPT_RSAKEY_BLOB*)blob.data();
                    const size_t modOff = sizeof(BCRYPT_RSAKEY_BLOB) + hdr->cbPublicExp;
                    if (modOff + hdr->cbModulus <= blob.size()) {
                        outMod.assign(blob.begin() + modOff, blob.begin() + modOff + hdr->cbModulus);
                    }
                }
            }
        }
        if (outMod.size() != 256) outMod.assign(256, fillByte);
        if (outPubBlob.size() < 283) {
            outPubBlob.assign(283, 0);
            BCRYPT_RSAKEY_BLOB* hdr = (BCRYPT_RSAKEY_BLOB*)outPubBlob.data();
            hdr->Magic = BCRYPT_RSAPUBLIC_MAGIC;
            hdr->BitLength = 2048;
            hdr->cbPublicExp = 3;
            hdr->cbModulus = 256;
            outPubBlob[sizeof(BCRYPT_RSAKEY_BLOB) + 0] = 0x01;
            outPubBlob[sizeof(BCRYPT_RSAKEY_BLOB) + 1] = 0x00;
            outPubBlob[sizeof(BCRYPT_RSAKEY_BLOB) + 2] = 0x01;
            std::memcpy(outPubBlob.data() + sizeof(BCRYPT_RSAKEY_BLOB) + 3, outMod.data(), 256);
        }
    };
    GenRsa2048(hRsaEkKey, rsaModulus, rsaEkPubBlob, 0xAA);
    GenRsa2048(hRsaAkKey, rsaAkModulus, rsaAkPubBlob, 0xBB);

    BCryptOpenAlgorithmProvider(&hEcdsaAlg, BCRYPT_ECDSA_P256_ALGORITHM, nullptr, 0);
    if (hEcdsaAlg && BCryptGenerateKeyPair(hEcdsaAlg, &hEccKey, 256, 0) == 0) {
        BCryptFinalizeKeyPair(hEccKey, 0);
        ULONG cb = 0;
        if (BCryptExportKey(hEccKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, nullptr, 0, &cb, 0) == 0 && cb >= sizeof(BCRYPT_ECCKEY_BLOB) + 64) {
            std::vector<uint8_t> blob(cb);
            if (BCryptExportKey(hEccKey, nullptr, BCRYPT_ECCPUBLIC_BLOB, blob.data(), cb, &cb, 0) == 0) {
                const auto* hdr = (const BCRYPT_ECCKEY_BLOB*)blob.data();
                if (hdr->cbKey == 32 && sizeof(BCRYPT_ECCKEY_BLOB) + 64 <= blob.size()) {
                    const uint8_t* xy = blob.data() + sizeof(BCRYPT_ECCKEY_BLOB);
                    eccX.assign(xy, xy + 32);
                    eccY.assign(xy + 32, xy + 64);
                }
            }
        }
    }
    if (eccX.size() != 32) eccX.assign(32, 0x11);
    if (eccY.size() != 32) eccY.assign(32, 0x22);

    rsaEkCertDer = BuildLabSelfSignedCert(true);
    eccEkCertDer = BuildLabSelfSignedCert(false);

    StoredTpmKey rsaEk;
    rsaEk.handle = PERSISTENT_RSA_EK;
    rsaEk.alg = TPM2_ALG_RSA;
    rsaEk.publicArea = BuildTpmtPublicRsa(0x000300B2u, TPM2_ALG_NULL, BuildTcgEkAuthPolicy(), true);
    rsaEk.name = Tpm2BNameOf(rsaEk.publicArea);
    rsaEk.qualifiedName = ComputeQualifiedNameFromParent(HierarchyQnBytes(0x4000000Bu), rsaEk.name);
    rsaEk.hKey = hRsaEkKey;
    keys[rsaEk.handle] = rsaEk;

    StoredTpmKey eccAk;
    eccAk.handle = PERSISTENT_ECC_AK;
    eccAk.alg = TPM2_ALG_ECC;
    eccAk.publicArea = BuildTpmtPublicEcc(0x00050072u, TPM2_ALG_ECDSA);
    eccAk.name = Tpm2BNameOf(eccAk.publicArea);
    eccAk.qualifiedName = ComputeQualifiedNameFromParent(rsaEk.qualifiedName, eccAk.name);
    eccAk.hKey = hEccKey;
    keys[eccAk.handle] = eccAk;

    Logger::Log("{GRN}[TBS] SoftTPM 2.0 ready: rsa_cert=%zu B, ecc_cert=%zu B{RESET}\n",
        rsaEkCertDer.size(), eccEkCertDer.size());
}

void SoftTpmState::SeedProfileTpmVreg() {
    if (vregSeeded) return;
    const auto prof = KevlarTelemetry::GetProfileSnapshot();
    if (!prof.Loaded || !KevlarGlobal::LoadSnapshotDir.empty()) return;
    const std::wstring vroot = VirtualFs::GetVregRoot();
    if (vroot.empty()) return;
    vregSeeded = true;

    std::wstring rsaThumb, eccThumb;
    auto rsaBlob = BuildSerializedCertStoreBlob(rsaEkCertDer, rsaThumb);
    auto eccBlob = BuildSerializedCertStoreBlob(eccEkCertDer, eccThumb);

    auto cleanDir = [](const std::wstring& dirPath) {
        std::error_code ec;
        std::filesystem::remove_all(dirPath, ec);
        std::filesystem::create_directories(dirPath, ec);
    };

    auto aikHash = Sha256Bytes(rsaAkPubBlob.data(), rsaAkPubBlob.size());
    const wchar_t* fwStr = (tpmManufacturerBe == 0x494E5443u) ? L"600.3.0.1" : L"3.94.1.5";
    const wchar_t* buildStr = L"26100";

    for (const wchar_t* setName : { L"CurrentControlSet", L"ControlSet001" }) {
        const std::wstring svcRoot = vroot + L"HKEY_LOCAL_MACHINE\\SYSTEM\\" + setName + L"\\Services\\";

        // 1. Clean & seed Services\TPM\WMI + Endorsement + EKCertStore / EKCertStoreECC
        std::error_code ec;
        const std::wstring tpmWmi = svcRoot + L"TPM\\WMI";
        cleanDir(tpmWmi);
        uint32_t one = 1u, zero = 0u;
        VirtualReg::WriteValueToFile(tpmWmi, L"UseNullDerivedOwnerAuth", 4u, &one, sizeof(one));
        VirtualReg::WriteValueToFile(tpmWmi, L"TpmBackedDeviceID", 4u, &one, sizeof(one));
        VirtualReg::WriteValueToFile(tpmWmi, L"TaskReadyForAttestation", 4u, &one, sizeof(one));
        VirtualReg::WriteValueToFile(tpmWmi, L"TaskReadyForStorage", 4u, &one, sizeof(one));
        VirtualReg::WriteValueToFile(tpmWmi, L"TaskInformationFlags", 4u, &zero, sizeof(zero));
        VirtualReg::WriteValueToFile(tpmWmi, L"AIKEnrollmentErrorCode", 4u, &zero, sizeof(zero));
        VirtualReg::WriteValueToFile(tpmWmi, L"TaskManufacturerId", 4u, &tpmManufacturerBe, sizeof(tpmManufacturerBe));
        VirtualReg::WriteValueToFile(tpmWmi, L"TaskOsBuildNumber", 1u, buildStr, (ULONG)((wcslen(buildStr) + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(tpmWmi, L"TaskFirmwareVersion", 1u, fwStr, (ULONG)((wcslen(fwStr) + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(tpmWmi, L"FirmwareVersionAtLastProvision", 1u, fwStr, (ULONG)((wcslen(fwStr) + 1) * sizeof(wchar_t)));
        VirtualReg::WriteValueToFile(tpmWmi, L"WindowsAIKHash", 3u, aikHash.data(), (ULONG)aikHash.size());

        const std::wstring endDir = tpmWmi + L"\\Endorsement";
        std::filesystem::create_directories(endDir, ec);
        VirtualReg::WriteValueToFile(endDir, L"EkNoFetch", 4u, &one, sizeof(one));
        VirtualReg::WriteValueToFile(endDir, L"EkTries", 4u, &one, sizeof(one));
        VirtualReg::WriteValueToFile(endDir, L"EkPub", 3u, rsaEkPubBlob.data(), (ULONG)rsaEkPubBlob.size());
        VirtualReg::WriteValueToFile(endDir + L"\\EKCertStore\\Certificates\\" + rsaThumb, L"Blob", 3u, rsaBlob.data(), (ULONG)rsaBlob.size());
        VirtualReg::WriteValueToFile(endDir + L"\\EKCertStoreECC\\Certificates\\" + eccThumb, L"Blob", 3u, eccBlob.data(), (ULONG)eccBlob.size());

        // 2. Clean standard Services\Tpm\PlatformQuoteKeys container
        const std::wstring pqk = svcRoot + L"Tpm\\PlatformQuoteKeys";
        cleanDir(pqk);
    }

    // 3. Add lab EK cert thumbprints to VReg AuthRoot and ROOT stores (do not wipe host certs)
    VirtualReg::WriteValueToFile(
        vroot + L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot\\Certificates\\" + rsaThumb,
        L"Blob", 3u, rsaBlob.data(), (ULONG)rsaBlob.size());
    VirtualReg::WriteValueToFile(
        vroot + L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\ROOT\\Certificates\\" + rsaThumb,
        L"Blob", 3u, rsaBlob.data(), (ULONG)rsaBlob.size());
    VirtualReg::WriteValueToFile(
        vroot + L"HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\SystemCertificates\\AuthRoot\\Certificates\\" + eccThumb,
        L"Blob", 3u, eccBlob.data(), (ULONG)eccBlob.size());

    Logger::Log("{GRN}[TBS] VReg provisioned: EKThumb=%ls (%zu B){RESET}\n",
        rsaThumb.c_str(), rsaBlob.size());
}

std::vector<uint8_t> SoftTpmState::SignWithKey(uint32_t handle, uint16_t algHint, const std::vector<uint8_t>& attestBytes) {
    auto dig = Sha256Bytes(attestBytes.data(), attestBytes.size());
    uint16_t useAlg = algHint;
    BCRYPT_KEY_HANDLE useRsa = hRsaAkKey ? hRsaAkKey : hRsaEkKey;
    BCRYPT_KEY_HANDLE useEcc = hEccKey;
    auto it = keys.find(handle);
    if (it != keys.end()) {
        useAlg = it->second.alg;
        if (it->second.alg == TPM2_ALG_RSA && it->second.hKey) useRsa = it->second.hKey;
        if (it->second.alg == TPM2_ALG_ECC && it->second.hKey) useEcc = it->second.hKey;
    }

    std::vector<uint8_t> sigOut;
    if (useAlg == TPM2_ALG_RSA && useRsa) {
        std::vector<uint8_t> rawSig(256, 0);
        BCRYPT_PKCS1_PADDING_INFO pad{BCRYPT_SHA256_ALGORITHM};
        ULONG cb = 0;
        BCryptSignHash(useRsa, &pad, dig.data(), 32, rawSig.data(), (ULONG)rawSig.size(), &cb, BCRYPT_PAD_PKCS1);
        rawSig.resize(cb ? cb : 256);
        AppendU16BE(sigOut, TPM2_ALG_RSASSA);
        AppendU16BE(sigOut, TPM2_ALG_SHA256);
        Append2BVec(sigOut, rawSig);
    } else {
        std::vector<uint8_t> rs(64, 0x33);
        if (useEcc) {
            ULONG cb = 0;
            BCryptSignHash(useEcc, nullptr, dig.data(), 32, rs.data(), (ULONG)rs.size(), &cb, 0);
        }
        AppendU16BE(sigOut, TPM2_ALG_ECDSA);
        AppendU16BE(sigOut, TPM2_ALG_SHA256);
        Append2B(sigOut, rs.data(), 32);
        Append2B(sigOut, rs.data() + 32, 32);
    }
    return sigOut;
}

} // namespace TbsTpmDetail

using namespace TbsTpmDetail;

uint32_t h_Tbsi_GetDeviceInfo(uint32_t Size, PVOID Info) {
    if (KevlarGlobal::DisableTpm) {
        Logger::Log("{YEL}[TBS] Tbsi_GetDeviceInfo(size=%u) -> TBS_E_TPM_NOT_FOUND (0x8028400f){RESET}\n", Size);
        return TBS_E_TPM_NOT_FOUND_CODE;
    }
    struct TpmDeviceInfo {
        uint32_t structVersion;
        uint32_t tpmVersion;
        uint32_t tpmInterfaceType;
        uint32_t tpmImpRevision;
    };
    auto* HostInfo = (TpmDeviceInfo*)UcPtr(Info);
    if (!HostInfo || Size < sizeof(TpmDeviceInfo)) {
        Logger::Log("{RED}[TBS] Tbsi_GetDeviceInfo invalid params size=%u info=%p{RESET}\n", Size, Info);
        return TBS_E_BAD_PARAMETER_CODE;
    }
    HostInfo->structVersion = 1u;
    HostInfo->tpmVersion = 2u;       // TPM_VERSION_20
    HostInfo->tpmInterfaceType = 1u; // TPM_IFTYPE_1 / CRB
    HostInfo->tpmImpRevision = 0u;
    {
        std::lock_guard<std::mutex> lk(g_Tpm.mu);
        g_Tpm.EnsureInit();
    }
    Logger::Log("{GRN}[TBS] Tbsi_GetDeviceInfo(size=%u) -> TPM 2.0 (rc=0x0){RESET}\n", Size);
    return TBS_SUCCESS_CODE;
}

uint32_t h_Tbsi_Is_Tpm_Present() {
    if (KevlarGlobal::DisableTpm) {
        Logger::Log("{YEL}[TBS] Tbsi_Is_Tpm_Present -> 0 (no-tpm){RESET}\n");
        return 0u;
    }
    Logger::Log("{GRN}[TBS] Tbsi_Is_Tpm_Present -> 1{RESET}\n");
    return 1u;
}

uint32_t h_Tbsi_Context_Create(PVOID pContextParams, PVOID* phContext) {
    if (KevlarGlobal::DisableTpm) {
        Logger::Log("{YEL}[TBS] Tbsi_Context_Create -> TBS_E_TPM_NOT_FOUND (0x8028400f){RESET}\n");
        return TBS_E_TPM_NOT_FOUND_CODE;
    }
    uint32_t Ver = 0;
    if (pContextParams) {
        auto* HostParams = (const uint32_t*)UcPtr(pContextParams);
        if (HostParams) Ver = HostParams[0];
    }
    auto* HostOut = (uint64_t*)UcPtr(phContext);
    if (!HostOut) return TBS_E_BAD_PARAMETER_CODE;
    *HostOut = 0x0000000054425301ULL;
    {
        std::lock_guard<std::mutex> lk(g_Tpm.mu);
        g_Tpm.EnsureInit();
    }
    Logger::Log("{GRN}[TBS] Tbsi_Context_Create(ver=%u) -> handle=0x54425301{RESET}\n", Ver);
    return TBS_SUCCESS_CODE;
}

uint32_t h_Tbsip_Context_Close(PVOID hContext) {
    Logger::Log("{GRY}[TBS] Tbsip_Context_Close(h=%p) -> 0{RESET}\n", hContext);
    return TBS_SUCCESS_CODE;
}

uint32_t h_Tbsip_Cancel_Commands(PVOID hContext) {
    Logger::Log("{GRY}[TBS] Tbsip_Cancel_Commands(h=%p) -> 0{RESET}\n", hContext);
    return TBS_SUCCESS_CODE;
}

uint32_t h_Tbsi_Get_TCG_Log(PVOID hContext, PUCHAR pOutputBuf, uint32_t* pOutputBufLen) {
    if (KevlarGlobal::DisableTpm) {
        return TBS_E_TPM_NOT_FOUND_CODE;
    }
    // Minimal TCG 2.0 SpecID Event03 header (65 bytes)
    std::vector<uint8_t> log(32, 0);
    // pcrIndex=0, eventType=3 (EV_NO_ACTION)
    log[4] = 3;
    const char sig[] = "Spec ID Event03";
    std::vector<uint8_t> ev;
    ev.insert(ev.end(), sig, sig + 16); // 16 bytes with NUL
    ev.push_back(0); ev.push_back(0); ev.push_back(0); ev.push_back(0); // platformClass=0 LE
    ev.push_back(0); ev.push_back(2); ev.push_back(0); ev.push_back(2); // specVer 2.00 + uintnSize=2
    ev.push_back(1); ev.push_back(0); ev.push_back(0); ev.push_back(0); // numberOfAlgorithms=1 LE
    ev.push_back(0x0B); ev.push_back(0x00); ev.push_back(0x20); ev.push_back(0x00); // SHA256, 32B
    ev.push_back(0); // vendorInfoSize=0
    const uint32_t evSz = (uint32_t)ev.size();
    memcpy(log.data() + 28, &evSz, 4);
    log.insert(log.end(), ev.begin(), ev.end());

    auto* HostLen = UcPtr(pOutputBufLen);
    if (!HostLen) return TBS_E_BAD_PARAMETER_CODE;
    auto* HostBuf = UcPtr(pOutputBuf);
    if (!HostBuf || *HostLen < log.size()) {
        *HostLen = (uint32_t)log.size();
        Logger::Log("{GRY}[TBS] Tbsi_Get_TCG_Log(h=%p) -> size_query=%u{RESET}\n", hContext, *HostLen);
        return TBS_E_INSUFFICIENT_BUFFER_CODE;
    }
    memcpy(HostBuf, log.data(), log.size());
    *HostLen = (uint32_t)log.size();
    Logger::Log("{GRN}[TBS] Tbsi_Get_TCG_Log(h=%p) -> copied %u B{RESET}\n", hContext, *HostLen);
    return TBS_SUCCESS_CODE;
}

namespace TbsTpm {
    void EnsureProvisionedVreg() {
        std::lock_guard<std::mutex> lk(g_Tpm.mu);
        g_Tpm.EnsureInit();
        g_Tpm.SeedProfileTpmVreg();
    }

    void EnsureNonTpmVreg() {
        if (!KevlarGlobal::LoadSnapshotDir.empty()) return;
        const std::wstring vroot = VirtualFs::GetVregRoot();
        if (vroot.empty()) return;
        std::error_code ec;
        for (const wchar_t* setName : { L"CurrentControlSet", L"ControlSet001" }) {
            const std::wstring svcRoot = vroot + L"HKEY_LOCAL_MACHINE\\SYSTEM\\" + setName + L"\\Services\\";
            std::filesystem::remove_all(svcRoot + L"TPM\\WMI", ec);
            std::filesystem::remove_all(svcRoot + L"Tpm\\PlatformQuoteKeys", ec);
        }
        Logger::Log("{YEL}[TBS] Non-TPM mode active: cleared VReg TPM keys{RESET}\n");
    }
}
