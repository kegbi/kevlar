#include "include/common.h"
#include "api/cng/cng_bcrypt.h"
#include <bcrypt.h>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#endif
#ifndef STATUS_BUFFER_TOO_SMALL
#define STATUS_BUFFER_TOO_SMALL ((NTSTATUS)0xC0000023L)
#endif
#ifndef STATUS_NOT_IMPLEMENTED
#define STATUS_NOT_IMPLEMENTED ((NTSTATUS)0xC0000002L)
#endif

namespace {

constexpr ULONG kMaxCngBufferBytes = 16u * 1024u * 1024u; // 16 MiB cap

enum class CngHandleKind : uint8_t {
    Algorithm = 1,
    Hash = 2,
    Key = 3,
};

struct CngEntry {
    std::mutex OpMutex;
    CngHandleKind Kind = CngHandleKind::Algorithm;
    PVOID RealHandle = nullptr;
    std::vector<uint8_t> ObjectBuffer;
    std::wstring AlgId;
};

std::mutex g_CngMu;
std::unordered_map<uint64_t, std::shared_ptr<CngEntry>> g_CngHandles;
uint64_t g_NextCngHandle = 0xBC000001ULL;

HMODULE GetBcryptDll() {
    static HMODULE Dll = LoadLibraryA("bcrypt.dll");
    return Dll;
}

template <typename FnT>
FnT GetBcryptFn(const char* Name) {
    HMODULE Dll = GetBcryptDll();
    return Dll ? reinterpret_cast<FnT>(GetProcAddress(Dll, Name)) : nullptr;
}

uc_engine* GetActiveUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

bool IsValidCngLen(ULONG Len) {
    return Len <= kMaxCngBufferBytes;
}

uint64_t RegisterCngHandle(std::shared_ptr<CngEntry> Entry) {
    std::lock_guard<std::mutex> Guard(g_CngMu);
    uint64_t GuestH = g_NextCngHandle++;
    g_CngHandles[GuestH] = std::move(Entry);
    return GuestH;
}

std::shared_ptr<CngEntry> LookupCngHandle(PVOID GuestHandle, CngHandleKind ExpectedKind) {
    if (!GuestHandle) return nullptr;
    std::lock_guard<std::mutex> Guard(g_CngMu);
    auto It = g_CngHandles.find((uint64_t)(uintptr_t)GuestHandle);
    if (It == g_CngHandles.end() || !It->second || It->second->Kind != ExpectedKind)
        return nullptr;
    return It->second;
}

std::shared_ptr<CngEntry> LookupCngAnyHandle(PVOID GuestHandle) {
    if (!GuestHandle) return nullptr;
    std::lock_guard<std::mutex> Guard(g_CngMu);
    auto It = g_CngHandles.find((uint64_t)(uintptr_t)GuestHandle);
    if (It == g_CngHandles.end()) return nullptr;
    return It->second;
}

std::shared_ptr<CngEntry> RemoveCngHandle(PVOID GuestHandle, CngHandleKind ExpectedKind) {
    if (!GuestHandle) return nullptr;
    std::lock_guard<std::mutex> Guard(g_CngMu);
    auto It = g_CngHandles.find((uint64_t)(uintptr_t)GuestHandle);
    if (It == g_CngHandles.end() || !It->second || It->second->Kind != ExpectedKind)
        return nullptr;
    auto Entry = std::move(It->second);
    g_CngHandles.erase(It);
    return Entry;
}

bool ReadGuestWideString(uc_engine* Uc, uint64_t GuestVa, std::wstring& Out, size_t MaxChars = 260) {
    Out.clear();
    if (!GuestVa) return false;
    for (size_t I = 0; I < MaxChars; ++I) {
        wchar_t Ch = 0;
        if (!UnicornMem::ReadGuestBytes(Uc, GuestVa + I * sizeof(wchar_t), &Ch, sizeof(Ch))) {
            Out.clear();
            return false;
        }
        if (Ch == L'\0') return true;
        Out.push_back(Ch);
    }
    return true;
}

ULONG QueryHostObjectLengthLocked(PVOID RealAlgHandle) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, LPCWSTR, PUCHAR, ULONG, PULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptGetProperty");
    if (!Fn || !RealAlgHandle) return 0;
    ULONG ObjLen = 0;
    ULONG CbRes = 0;
    if (Fn(RealAlgHandle, BCRYPT_OBJECT_LENGTH, reinterpret_cast<PUCHAR>(&ObjLen), sizeof(ObjLen), &CbRes, 0) >= 0) {
        return (ObjLen <= kMaxCngBufferBytes) ? ObjLen : 0;
    }
    return 0;
}

bool WriteGuestU64(uc_engine* Uc, PVOID GuestPtr, uint64_t Val) {
    return GuestPtr && UnicornMem::WriteGuestBytes(Uc, (uint64_t)GuestPtr, &Val, sizeof(Val));
}

bool WriteGuestU32(uc_engine* Uc, PULONG GuestPtr, ULONG Val) {
    return GuestPtr && UnicornMem::WriteGuestBytes(Uc, (uint64_t)GuestPtr, &Val, sizeof(Val));
}

struct MarshaledPadding {
    bool IsAuthInfo = false;
    uint64_t GuestAuthInfoVa = 0;
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO HostAuthInfo{};
    std::vector<uint8_t> Nonce;
    std::vector<uint8_t> AuthData;
    std::vector<uint8_t> Tag;
    std::vector<uint8_t> MacContext;
    uint64_t GuestTagVa = 0;
    uint64_t GuestMacCtxVa = 0;

    BCRYPT_PKCS1_PADDING_INFO Pkcs1{};
    BCRYPT_PSS_PADDING_INFO Pss{};
    BCRYPT_OAEP_PADDING_INFO Oaep{};
    std::wstring AlgStr;
    std::vector<uint8_t> Label;

    PVOID HostPtr = nullptr;

    void WriteBack(uc_engine* Uc) const {
        if (!IsAuthInfo || !GuestAuthInfoVa) return;
        if (GuestTagVa && !Tag.empty()) {
            UnicornMem::WriteGuestBytes(Uc, GuestTagVa, Tag.data(), Tag.size());
        }
        if (GuestMacCtxVa && !MacContext.empty()) {
            UnicornMem::WriteGuestBytes(Uc, GuestMacCtxVa, MacContext.data(), MacContext.size());
        }
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO GuestCopy{};
        if (UnicornMem::ReadGuestBytes(Uc, GuestAuthInfoVa, &GuestCopy, sizeof(GuestCopy))) {
            GuestCopy.cbMacContext = HostAuthInfo.cbMacContext;
            GuestCopy.cbAAD = HostAuthInfo.cbAAD;
            GuestCopy.cbData = HostAuthInfo.cbData;
            GuestCopy.dwFlags = HostAuthInfo.dwFlags;
            UnicornMem::WriteGuestBytes(Uc, GuestAuthInfoVa, &GuestCopy, sizeof(GuestCopy));
        }
    }
};

bool MarshalPaddingInfo(uc_engine* Uc, PVOID GuestPadPtr, ULONG Flags, bool IsSignOrVerify, bool IsEncryptOrDecrypt, MarshaledPadding& Out) {
    Out = MarshaledPadding{};
    if (!GuestPadPtr) return true;
    const uint64_t PadVa = (uint64_t)GuestPadPtr;

    if (IsEncryptOrDecrypt && (Flags & BCRYPT_PAD_OAEP)) {
        BCRYPT_OAEP_PADDING_INFO GuestOaep{};
        if (!UnicornMem::ReadGuestBytes(Uc, PadVa, &GuestOaep, sizeof(GuestOaep)))
            return false;
        if (GuestOaep.pszAlgId) {
            if (!ReadGuestWideString(Uc, (uint64_t)GuestOaep.pszAlgId, Out.AlgStr))
                return false;
            Out.Oaep.pszAlgId = Out.AlgStr.c_str();
        }
        if (GuestOaep.cbLabel > 0) {
            if (!GuestOaep.pbLabel || GuestOaep.cbLabel > 0x100000u) return false;
            Out.Label.resize(GuestOaep.cbLabel);
            if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)GuestOaep.pbLabel, Out.Label.data(), GuestOaep.cbLabel))
                return false;
            Out.Oaep.pbLabel = Out.Label.data();
            Out.Oaep.cbLabel = GuestOaep.cbLabel;
        }
        Out.HostPtr = &Out.Oaep;
        return true;
    }

    if (IsSignOrVerify && (Flags & BCRYPT_PAD_PKCS1)) {
        BCRYPT_PKCS1_PADDING_INFO GuestPkcs1{};
        if (!UnicornMem::ReadGuestBytes(Uc, PadVa, &GuestPkcs1, sizeof(GuestPkcs1)))
            return false;
        if (GuestPkcs1.pszAlgId) {
            if (!ReadGuestWideString(Uc, (uint64_t)GuestPkcs1.pszAlgId, Out.AlgStr))
                return false;
            Out.Pkcs1.pszAlgId = Out.AlgStr.c_str();
        }
        Out.HostPtr = &Out.Pkcs1;
        return true;
    }

    if (IsSignOrVerify && (Flags & BCRYPT_PAD_PSS)) {
        BCRYPT_PSS_PADDING_INFO GuestPss{};
        if (!UnicornMem::ReadGuestBytes(Uc, PadVa, &GuestPss, sizeof(GuestPss)))
            return false;
        if (GuestPss.pszAlgId) {
            if (!ReadGuestWideString(Uc, (uint64_t)GuestPss.pszAlgId, Out.AlgStr))
                return false;
            Out.Pss.pszAlgId = Out.AlgStr.c_str();
        }
        Out.Pss.cbSalt = GuestPss.cbSalt;
        Out.HostPtr = &Out.Pss;
        return true;
    }

    if (IsEncryptOrDecrypt) {
        BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO GuestInfo{};
        if (!UnicornMem::ReadGuestBytes(Uc, PadVa, &GuestInfo, sizeof(GuestInfo)))
            return false;
        if (GuestInfo.cbSize == sizeof(BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO) &&
            GuestInfo.dwInfoVersion == BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO_VERSION) {
            Out.IsAuthInfo = true;
            Out.GuestAuthInfoVa = PadVa;
            Out.HostAuthInfo = GuestInfo;
            Out.HostAuthInfo.pbNonce = nullptr;
            Out.HostAuthInfo.pbAuthData = nullptr;
            Out.HostAuthInfo.pbTag = nullptr;
            Out.HostAuthInfo.pbMacContext = nullptr;

            if (GuestInfo.cbNonce > 0) {
                if (!GuestInfo.pbNonce || GuestInfo.cbNonce > 0x10000u) return false;
                Out.Nonce.resize(GuestInfo.cbNonce);
                if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)GuestInfo.pbNonce, Out.Nonce.data(), GuestInfo.cbNonce))
                    return false;
                Out.HostAuthInfo.pbNonce = Out.Nonce.data();
            }
            if (GuestInfo.cbAuthData > 0) {
                if (!GuestInfo.pbAuthData || !IsValidCngLen(GuestInfo.cbAuthData)) return false;
                Out.AuthData.resize(GuestInfo.cbAuthData);
                if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)GuestInfo.pbAuthData, Out.AuthData.data(), GuestInfo.cbAuthData))
                    return false;
                Out.HostAuthInfo.pbAuthData = Out.AuthData.data();
            }
            if (GuestInfo.cbTag > 0) {
                if (!GuestInfo.pbTag || GuestInfo.cbTag > 0x10000u) return false;
                Out.Tag.resize(GuestInfo.cbTag);
                if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)GuestInfo.pbTag, Out.Tag.data(), GuestInfo.cbTag))
                    return false;
                Out.HostAuthInfo.pbTag = Out.Tag.data();
                Out.GuestTagVa = (uint64_t)GuestInfo.pbTag;
            }
            if (GuestInfo.cbMacContext > 0) {
                if (!GuestInfo.pbMacContext || GuestInfo.cbMacContext > 0x10000u) return false;
                Out.MacContext.resize(GuestInfo.cbMacContext);
                if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)GuestInfo.pbMacContext, Out.MacContext.data(), GuestInfo.cbMacContext))
                    return false;
                Out.HostAuthInfo.pbMacContext = Out.MacContext.data();
                Out.GuestMacCtxVa = (uint64_t)GuestInfo.pbMacContext;
            }
            Out.HostPtr = &Out.HostAuthInfo;
            return true;
        }
    }

    return true;
}

NTSTATUS h_BCryptOpenAlgorithmProvider(PVOID* phAlgorithm, LPCWSTR pszAlgId, LPCWSTR pszImplementation, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID*, LPCWSTR, LPCWSTR, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptOpenAlgorithmProvider");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!phAlgorithm || !pszAlgId) return STATUS_INVALID_PARAMETER;
    uc_engine* Uc = GetActiveUc();
    std::wstring AlgStr, ImplStr;
    if (!ReadGuestWideString(Uc, (uint64_t)pszAlgId, AlgStr)) return STATUS_INVALID_PARAMETER;
    LPCWSTR ImplPtr = nullptr;
    if (pszImplementation) {
        if (!ReadGuestWideString(Uc, (uint64_t)pszImplementation, ImplStr)) return STATUS_INVALID_PARAMETER;
        ImplPtr = ImplStr.c_str();
    }
    PVOID RealAlg = nullptr;
    NTSTATUS St = Fn(&RealAlg, AlgStr.c_str(), ImplPtr, dwFlags);
    if (St >= 0 && RealAlg) {
        auto Entry = std::make_shared<CngEntry>();
        Entry->Kind = CngHandleKind::Algorithm;
        Entry->RealHandle = RealAlg;
        Entry->AlgId = AlgStr;
        uint64_t GuestH = RegisterCngHandle(std::move(Entry));
        WriteGuestU64(Uc, phAlgorithm, GuestH);
        Logger::Log("{CYN}\tBCryptOpenAlgorithmProvider: alg=%ls flags=0x%x -> handle=0x%llx{RESET}\n",
            AlgStr.c_str(), dwFlags, GuestH);
    } else {
        WriteGuestU64(Uc, phAlgorithm, 0);
    }
    return St;
}

NTSTATUS h_BCryptCloseAlgorithmProvider(PVOID hAlgorithm, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptCloseAlgorithmProvider");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    auto Entry = RemoveCngHandle(hAlgorithm, CngHandleKind::Algorithm);
    if (!Entry) return STATUS_INVALID_HANDLE;
    std::lock_guard<std::mutex> OpGuard(Entry->OpMutex);
    if (!Entry->RealHandle) return STATUS_INVALID_HANDLE;
    NTSTATUS St = Fn(Entry->RealHandle, dwFlags);
    Entry->RealHandle = nullptr;
    return St;
}

NTSTATUS h_BCryptGetProperty(PVOID hObject, LPCWSTR pszProperty, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, LPCWSTR, PUCHAR, ULONG, PULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptGetProperty");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbOutput)) return STATUS_INVALID_PARAMETER;
    auto Entry = LookupCngAnyHandle(hObject);
    if (!Entry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::wstring PropStr;
    if (!pszProperty || !ReadGuestWideString(Uc, (uint64_t)pszProperty, PropStr))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> OutBuf(cbOutput > 0 ? cbOutput : 1u, 0);
    ULONG Res = 0;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(Entry->OpMutex);
        if (!Entry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(Entry->RealHandle, PropStr.c_str(), pbOutput ? OutBuf.data() : nullptr, cbOutput, &Res, dwFlags);
    }
    if (pcbResult) WriteGuestU32(Uc, pcbResult, Res);
    if (St >= 0 && pbOutput && cbOutput > 0) {
        ULONG CopyLen = (Res <= cbOutput) ? Res : cbOutput;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)pbOutput, OutBuf.data(), CopyLen);
    }
    return St;
}

NTSTATUS h_BCryptSetProperty(PVOID hObject, LPCWSTR pszProperty, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, LPCWSTR, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptSetProperty");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbInput)) return STATUS_INVALID_PARAMETER;
    auto Entry = LookupCngAnyHandle(hObject);
    if (!Entry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::wstring PropStr;
    if (!pszProperty || !ReadGuestWideString(Uc, (uint64_t)pszProperty, PropStr))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> InBuf(cbInput > 0 ? cbInput : 1u, 0);
    if (cbInput > 0 && (!pbInput || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbInput, InBuf.data(), cbInput)))
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> OpGuard(Entry->OpMutex);
    if (!Entry->RealHandle) return STATUS_INVALID_HANDLE;
    return Fn(Entry->RealHandle, PropStr.c_str(), pbInput ? InBuf.data() : nullptr, cbInput, dwFlags);
}

NTSTATUS h_BCryptCreateHash(PVOID hAlgorithm, PVOID* phHash, PUCHAR pbHashObject, ULONG cbHashObject, PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptCreateHash");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!phHash || !IsValidCngLen(cbSecret)) return STATUS_INVALID_PARAMETER;
    auto AlgEntry = LookupCngHandle(hAlgorithm, CngHandleKind::Algorithm);
    if (!AlgEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::vector<uint8_t> SecBuf(cbSecret > 0 ? cbSecret : 1u, 0);
    if (cbSecret > 0 && (!pbSecret || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbSecret, SecBuf.data(), cbSecret)))
        return STATUS_INVALID_PARAMETER;
    auto HashEntry = std::make_shared<CngEntry>();
    HashEntry->Kind = CngHandleKind::Hash;
    HashEntry->AlgId = AlgEntry->AlgId;
    PVOID RealHash = nullptr;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> AlgGuard(AlgEntry->OpMutex);
        if (!AlgEntry->RealHandle) return STATUS_INVALID_HANDLE;
        ULONG ObjLen = QueryHostObjectLengthLocked(AlgEntry->RealHandle);
        if (pbHashObject && cbHashObject < ObjLen)
            return STATUS_BUFFER_TOO_SMALL;
        HashEntry->ObjectBuffer.assign(ObjLen > 0 ? ObjLen : 1u, 0);
        St = Fn(AlgEntry->RealHandle, &RealHash,
            ObjLen > 0 ? HashEntry->ObjectBuffer.data() : nullptr, ObjLen,
            (pbSecret && cbSecret > 0) ? SecBuf.data() : nullptr, cbSecret, dwFlags);
    }
    if (St >= 0 && RealHash) {
        HashEntry->RealHandle = RealHash;
        uint64_t GuestH = RegisterCngHandle(std::move(HashEntry));
        WriteGuestU64(Uc, phHash, GuestH);
    } else {
        WriteGuestU64(Uc, phHash, 0);
    }
    return St;
}

NTSTATUS h_BCryptHashData(PVOID hHash, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptHashData");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbInput)) return STATUS_INVALID_PARAMETER;
    auto HashEntry = LookupCngHandle(hHash, CngHandleKind::Hash);
    if (!HashEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::vector<uint8_t> InBuf(cbInput > 0 ? cbInput : 1u, 0);
    if (cbInput > 0 && (!pbInput || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbInput, InBuf.data(), cbInput)))
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> OpGuard(HashEntry->OpMutex);
    if (!HashEntry->RealHandle) return STATUS_INVALID_HANDLE;
    return Fn(HashEntry->RealHandle, cbInput > 0 ? InBuf.data() : nullptr, cbInput, dwFlags);
}

NTSTATUS h_BCryptFinishHash(PVOID hHash, PUCHAR pbOutput, ULONG cbOutput, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptFinishHash");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbOutput)) return STATUS_INVALID_PARAMETER;
    auto HashEntry = LookupCngHandle(hHash, CngHandleKind::Hash);
    if (!HashEntry) return STATUS_INVALID_HANDLE;
    if (cbOutput > 0 && !pbOutput) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> OutBuf(cbOutput > 0 ? cbOutput : 1u, 0);
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(HashEntry->OpMutex);
        if (!HashEntry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(HashEntry->RealHandle, cbOutput > 0 ? OutBuf.data() : nullptr, cbOutput, dwFlags);
    }
    if (St >= 0 && cbOutput > 0) {
        UnicornMem::WriteGuestBytes(GetActiveUc(), (uint64_t)pbOutput, OutBuf.data(), cbOutput);
    }
    return St;
}

NTSTATUS h_BCryptDestroyHash(PVOID hHash) {
    using FnT = NTSTATUS(WINAPI*)(PVOID);
    auto Fn = GetBcryptFn<FnT>("BCryptDestroyHash");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    auto HashEntry = RemoveCngHandle(hHash, CngHandleKind::Hash);
    if (!HashEntry) return STATUS_INVALID_HANDLE;
    std::lock_guard<std::mutex> OpGuard(HashEntry->OpMutex);
    if (!HashEntry->RealHandle) return STATUS_INVALID_HANDLE;
    NTSTATUS St = Fn(HashEntry->RealHandle);
    HashEntry->RealHandle = nullptr;
    return St;
}

NTSTATUS h_BCryptDuplicateHash(PVOID hHash, PVOID* phNewHash, PUCHAR pbHashObject, ULONG cbHashObject, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID*, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptDuplicateHash");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!phNewHash) return STATUS_INVALID_PARAMETER;
    auto SrcEntry = LookupCngHandle(hHash, CngHandleKind::Hash);
    if (!SrcEntry) return STATUS_INVALID_HANDLE;
    auto NewEntry = std::make_shared<CngEntry>();
    NewEntry->Kind = CngHandleKind::Hash;
    NewEntry->AlgId = SrcEntry->AlgId;
    PVOID RealNew = nullptr;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(SrcEntry->OpMutex);
        if (!SrcEntry->RealHandle) return STATUS_INVALID_HANDLE;
        ULONG ObjLen = (ULONG)SrcEntry->ObjectBuffer.size();
        if (pbHashObject && cbHashObject < ObjLen)
            return STATUS_BUFFER_TOO_SMALL;
        NewEntry->ObjectBuffer.assign(ObjLen > 0 ? ObjLen : 1u, 0);
        St = Fn(SrcEntry->RealHandle, &RealNew,
            ObjLen > 0 ? NewEntry->ObjectBuffer.data() : nullptr, ObjLen, dwFlags);
    }
    uc_engine* Uc = GetActiveUc();
    if (St >= 0 && RealNew) {
        NewEntry->RealHandle = RealNew;
        uint64_t GuestH = RegisterCngHandle(std::move(NewEntry));
        WriteGuestU64(Uc, phNewHash, GuestH);
    } else {
        WriteGuestU64(Uc, phNewHash, 0);
    }
    return St;
}

NTSTATUS h_BCryptGenRandom(PVOID hAlgorithm, PUCHAR pbBuffer, ULONG cbBuffer, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptGenRandom");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbBuffer)) return STATUS_INVALID_PARAMETER;
    if (cbBuffer > 0 && !pbBuffer) return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> Buf(cbBuffer > 0 ? cbBuffer : 1u, 0);
    NTSTATUS St;
    if (hAlgorithm) {
        auto AlgEntry = LookupCngHandle(hAlgorithm, CngHandleKind::Algorithm);
        if (!AlgEntry) return STATUS_INVALID_HANDLE;
        std::lock_guard<std::mutex> OpGuard(AlgEntry->OpMutex);
        if (!AlgEntry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(AlgEntry->RealHandle, cbBuffer > 0 ? Buf.data() : nullptr, cbBuffer, dwFlags);
    } else {
        St = Fn(nullptr, cbBuffer > 0 ? Buf.data() : nullptr, cbBuffer, dwFlags);
    }
    if (St >= 0 && cbBuffer > 0) {
        UnicornMem::WriteGuestBytes(GetActiveUc(), (uint64_t)pbBuffer, Buf.data(), cbBuffer);
    }
    return St;
}

NTSTATUS h_BCryptGenerateSymmetricKey(PVOID hAlgorithm, PVOID* phKey, PUCHAR pbKeyObject, ULONG cbKeyObject, PUCHAR pbSecret, ULONG cbSecret, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID*, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptGenerateSymmetricKey");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!phKey || !IsValidCngLen(cbSecret)) return STATUS_INVALID_PARAMETER;
    auto AlgEntry = LookupCngHandle(hAlgorithm, CngHandleKind::Algorithm);
    if (!AlgEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::vector<uint8_t> SecBuf(cbSecret > 0 ? cbSecret : 1u, 0);
    if (cbSecret > 0 && (!pbSecret || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbSecret, SecBuf.data(), cbSecret)))
        return STATUS_INVALID_PARAMETER;
    auto KeyEntry = std::make_shared<CngEntry>();
    KeyEntry->Kind = CngHandleKind::Key;
    KeyEntry->AlgId = AlgEntry->AlgId;
    PVOID RealKey = nullptr;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> AlgGuard(AlgEntry->OpMutex);
        if (!AlgEntry->RealHandle) return STATUS_INVALID_HANDLE;
        ULONG ObjLen = QueryHostObjectLengthLocked(AlgEntry->RealHandle);
        if (pbKeyObject && cbKeyObject < ObjLen)
            return STATUS_BUFFER_TOO_SMALL;
        KeyEntry->ObjectBuffer.assign(ObjLen > 0 ? ObjLen : 1u, 0);
        St = Fn(AlgEntry->RealHandle, &RealKey,
            ObjLen > 0 ? KeyEntry->ObjectBuffer.data() : nullptr, ObjLen,
            cbSecret > 0 ? SecBuf.data() : nullptr, cbSecret, dwFlags);
    }
    if (St >= 0 && RealKey) {
        KeyEntry->RealHandle = RealKey;
        uint64_t GuestH = RegisterCngHandle(std::move(KeyEntry));
        WriteGuestU64(Uc, phKey, GuestH);
    } else {
        WriteGuestU64(Uc, phKey, 0);
    }
    return St;
}

NTSTATUS CryptCommon(bool IsEncrypt, PVOID hKey, PUCHAR pbInput, ULONG cbInput, PVOID pPaddingInfo,
    PUCHAR pbIV, ULONG cbIV, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PUCHAR, ULONG, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>(IsEncrypt ? "BCryptEncrypt" : "BCryptDecrypt");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbInput) || !IsValidCngLen(cbOutput) || !IsValidCngLen(cbIV))
        return STATUS_INVALID_PARAMETER;
    auto KeyEntry = LookupCngHandle(hKey, CngHandleKind::Key);
    if (!KeyEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::vector<uint8_t> InBuf(cbInput > 0 ? cbInput : 1u, 0);
    if (cbInput > 0 && (!pbInput || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbInput, InBuf.data(), cbInput)))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> IvBuf(cbIV > 0 ? cbIV : 1u, 0);
    if (cbIV > 0 && (!pbIV || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbIV, IvBuf.data(), cbIV)))
        return STATUS_INVALID_PARAMETER;
    MarshaledPadding Pad;
    if (!MarshalPaddingInfo(Uc, pPaddingInfo, dwFlags, false, true, Pad))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> OutBuf(cbOutput > 0 ? cbOutput : 1u, 0);
    ULONG Res = 0;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(KeyEntry->OpMutex);
        if (!KeyEntry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(KeyEntry->RealHandle,
            cbInput > 0 ? InBuf.data() : nullptr, cbInput,
            Pad.HostPtr,
            cbIV > 0 ? IvBuf.data() : nullptr, cbIV,
            pbOutput ? OutBuf.data() : nullptr, cbOutput,
            &Res, dwFlags);
    }
    if (pcbResult) WriteGuestU32(Uc, pcbResult, Res);
    if (St >= 0) {
        if (pbOutput && cbOutput > 0 && Res > 0) {
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)pbOutput, OutBuf.data(), (Res <= cbOutput) ? Res : cbOutput);
        }
        if (pbIV && cbIV > 0) {
            UnicornMem::WriteGuestBytes(Uc, (uint64_t)pbIV, IvBuf.data(), cbIV);
        }
        Pad.WriteBack(Uc);
    }
    return St;
}

NTSTATUS h_BCryptEncrypt(PVOID hKey, PUCHAR pbInput, ULONG cbInput, PVOID pPaddingInfo, PUCHAR pbIV, ULONG cbIV, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags) {
    return CryptCommon(true, hKey, pbInput, cbInput, pPaddingInfo, pbIV, cbIV, pbOutput, cbOutput, pcbResult, dwFlags);
}

NTSTATUS h_BCryptDecrypt(PVOID hKey, PUCHAR pbInput, ULONG cbInput, PVOID pPaddingInfo, PUCHAR pbIV, ULONG cbIV, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags) {
    return CryptCommon(false, hKey, pbInput, cbInput, pPaddingInfo, pbIV, cbIV, pbOutput, cbOutput, pcbResult, dwFlags);
}

NTSTATUS h_BCryptDestroyKey(PVOID hKey) {
    using FnT = NTSTATUS(WINAPI*)(PVOID);
    auto Fn = GetBcryptFn<FnT>("BCryptDestroyKey");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    auto KeyEntry = RemoveCngHandle(hKey, CngHandleKind::Key);
    if (!KeyEntry) return STATUS_INVALID_HANDLE;
    std::lock_guard<std::mutex> OpGuard(KeyEntry->OpMutex);
    if (!KeyEntry->RealHandle) return STATUS_INVALID_HANDLE;
    NTSTATUS St = Fn(KeyEntry->RealHandle);
    KeyEntry->RealHandle = nullptr;
    return St;
}

NTSTATUS h_BCryptImportKeyPair(PVOID hAlgorithm, PVOID hImportKey, LPCWSTR pszBlobType, PVOID* phKey, PUCHAR pbInput, ULONG cbInput, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID, LPCWSTR, PVOID*, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptImportKeyPair");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!phKey || !IsValidCngLen(cbInput)) return STATUS_INVALID_PARAMETER;
    auto AlgEntry = LookupCngHandle(hAlgorithm, CngHandleKind::Algorithm);
    if (!AlgEntry) return STATUS_INVALID_HANDLE;
    std::shared_ptr<CngEntry> ImpEntry;
    if (hImportKey) {
        ImpEntry = LookupCngHandle(hImportKey, CngHandleKind::Key);
        if (!ImpEntry) return STATUS_INVALID_HANDLE;
    }
    uc_engine* Uc = GetActiveUc();
    std::wstring BlobType;
    if (!pszBlobType || !ReadGuestWideString(Uc, (uint64_t)pszBlobType, BlobType))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> InBuf(cbInput > 0 ? cbInput : 1u, 0);
    if (cbInput > 0 && (!pbInput || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbInput, InBuf.data(), cbInput)))
        return STATUS_INVALID_PARAMETER;
    PVOID RealKey = nullptr;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> AlgGuard(AlgEntry->OpMutex);
        if (!AlgEntry->RealHandle) return STATUS_INVALID_HANDLE;
        if (ImpEntry) {
            std::lock_guard<std::mutex> ImpGuard(ImpEntry->OpMutex);
            if (!ImpEntry->RealHandle) return STATUS_INVALID_HANDLE;
            St = Fn(AlgEntry->RealHandle, ImpEntry->RealHandle, BlobType.c_str(), &RealKey, cbInput > 0 ? InBuf.data() : nullptr, cbInput, dwFlags);
        } else {
            St = Fn(AlgEntry->RealHandle, nullptr, BlobType.c_str(), &RealKey, cbInput > 0 ? InBuf.data() : nullptr, cbInput, dwFlags);
        }
    }
    if (St >= 0 && RealKey) {
        auto KeyEntry = std::make_shared<CngEntry>();
        KeyEntry->Kind = CngHandleKind::Key;
        KeyEntry->RealHandle = RealKey;
        KeyEntry->AlgId = AlgEntry->AlgId;
        uint64_t GuestH = RegisterCngHandle(std::move(KeyEntry));
        WriteGuestU64(Uc, phKey, GuestH);
        Logger::Log("{CYN}\tBCryptImportKeyPair: type=%ls cbIn=%u -> key=0x%llx{RESET}\n", BlobType.c_str(), cbInput, GuestH);
    } else {
        WriteGuestU64(Uc, phKey, 0);
    }
    return St;
}

NTSTATUS h_BCryptVerifySignature(PVOID hKey, PVOID pPaddingInfo, PUCHAR pbHash, ULONG cbHash, PUCHAR pbSignature, ULONG cbSignature, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptVerifySignature");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbHash) || !IsValidCngLen(cbSignature)) return STATUS_INVALID_PARAMETER;
    auto KeyEntry = LookupCngHandle(hKey, CngHandleKind::Key);
    if (!KeyEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    MarshaledPadding Pad;
    if (!MarshalPaddingInfo(Uc, pPaddingInfo, dwFlags, true, false, Pad))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> HashBuf(cbHash > 0 ? cbHash : 1u, 0);
    std::vector<uint8_t> SigBuf(cbSignature > 0 ? cbSignature : 1u, 0);
    if (cbHash > 0 && (!pbHash || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbHash, HashBuf.data(), cbHash)))
        return STATUS_INVALID_PARAMETER;
    if (cbSignature > 0 && (!pbSignature || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbSignature, SigBuf.data(), cbSignature)))
        return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> OpGuard(KeyEntry->OpMutex);
    if (!KeyEntry->RealHandle) return STATUS_INVALID_HANDLE;
    return Fn(KeyEntry->RealHandle, Pad.HostPtr,
        cbHash > 0 ? HashBuf.data() : nullptr, cbHash,
        cbSignature > 0 ? SigBuf.data() : nullptr, cbSignature, dwFlags);
}

NTSTATUS h_BCryptSignHash(PVOID hKey, PVOID pPaddingInfo, PUCHAR pbInput, ULONG cbInput, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID, PUCHAR, ULONG, PUCHAR, ULONG, PULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptSignHash");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbInput) || !IsValidCngLen(cbOutput)) return STATUS_INVALID_PARAMETER;
    auto KeyEntry = LookupCngHandle(hKey, CngHandleKind::Key);
    if (!KeyEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    MarshaledPadding Pad;
    if (!MarshalPaddingInfo(Uc, pPaddingInfo, dwFlags, true, false, Pad))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> InBuf(cbInput > 0 ? cbInput : 1u, 0);
    if (cbInput > 0 && (!pbInput || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbInput, InBuf.data(), cbInput)))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> OutBuf(cbOutput > 0 ? cbOutput : 1u, 0);
    ULONG Res = 0;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(KeyEntry->OpMutex);
        if (!KeyEntry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(KeyEntry->RealHandle, Pad.HostPtr,
            cbInput > 0 ? InBuf.data() : nullptr, cbInput,
            pbOutput ? OutBuf.data() : nullptr, cbOutput, &Res, dwFlags);
    }
    if (pcbResult) WriteGuestU32(Uc, pcbResult, Res);
    if (St >= 0 && pbOutput && cbOutput > 0 && Res > 0) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)pbOutput, OutBuf.data(), (Res <= cbOutput) ? Res : cbOutput);
    }
    return St;
}

NTSTATUS h_BCryptExportKey(PVOID hKey, PVOID hExportKey, LPCWSTR pszBlobType, PUCHAR pbOutput, ULONG cbOutput, PULONG pcbResult, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID, LPCWSTR, PUCHAR, ULONG, PULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptExportKey");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbOutput)) return STATUS_INVALID_PARAMETER;
    auto KeyEntry = LookupCngHandle(hKey, CngHandleKind::Key);
    if (!KeyEntry) return STATUS_INVALID_HANDLE;
    std::shared_ptr<CngEntry> ExpEntry;
    if (hExportKey) {
        ExpEntry = LookupCngHandle(hExportKey, CngHandleKind::Key);
        if (!ExpEntry) return STATUS_INVALID_HANDLE;
    }
    uc_engine* Uc = GetActiveUc();
    std::wstring BlobType;
    if (!pszBlobType || !ReadGuestWideString(Uc, (uint64_t)pszBlobType, BlobType))
        return STATUS_INVALID_PARAMETER;
    std::vector<uint8_t> OutBuf(cbOutput > 0 ? cbOutput : 1u, 0);
    ULONG Res = 0;
    NTSTATUS St;
    {
        if (ExpEntry && ExpEntry != KeyEntry) {
            std::scoped_lock OpGuard(KeyEntry->OpMutex, ExpEntry->OpMutex);
            if (!KeyEntry->RealHandle || !ExpEntry->RealHandle) return STATUS_INVALID_HANDLE;
            St = Fn(KeyEntry->RealHandle, ExpEntry->RealHandle, BlobType.c_str(), pbOutput ? OutBuf.data() : nullptr, cbOutput, &Res, dwFlags);
        } else {
            std::lock_guard<std::mutex> KeyGuard(KeyEntry->OpMutex);
            if (!KeyEntry->RealHandle) return STATUS_INVALID_HANDLE;
            St = Fn(KeyEntry->RealHandle, ExpEntry ? ExpEntry->RealHandle : nullptr, BlobType.c_str(), pbOutput ? OutBuf.data() : nullptr, cbOutput, &Res, dwFlags);
        }
    }
    if (pcbResult) WriteGuestU32(Uc, pcbResult, Res);
    if (St >= 0 && pbOutput && cbOutput > 0 && Res > 0) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)pbOutput, OutBuf.data(), (Res <= cbOutput) ? Res : cbOutput);
    }
    return St;
}

NTSTATUS h_BCryptGenerateKeyPair(PVOID hAlgorithm, PVOID* phKey, ULONG dwLength, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PVOID*, ULONG, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptGenerateKeyPair");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!phKey) return STATUS_INVALID_PARAMETER;
    auto AlgEntry = LookupCngHandle(hAlgorithm, CngHandleKind::Algorithm);
    if (!AlgEntry) return STATUS_INVALID_HANDLE;
    PVOID RealKey = nullptr;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(AlgEntry->OpMutex);
        if (!AlgEntry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(AlgEntry->RealHandle, &RealKey, dwLength, dwFlags);
    }
    uc_engine* Uc = GetActiveUc();
    if (St >= 0 && RealKey) {
        auto KeyEntry = std::make_shared<CngEntry>();
        KeyEntry->Kind = CngHandleKind::Key;
        KeyEntry->RealHandle = RealKey;
        KeyEntry->AlgId = AlgEntry->AlgId;
        uint64_t GuestH = RegisterCngHandle(std::move(KeyEntry));
        WriteGuestU64(Uc, phKey, GuestH);
    } else {
        WriteGuestU64(Uc, phKey, 0);
    }
    return St;
}

NTSTATUS h_BCryptFinalizeKeyPair(PVOID hKey, ULONG dwFlags) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptFinalizeKeyPair");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    auto KeyEntry = LookupCngHandle(hKey, CngHandleKind::Key);
    if (!KeyEntry) return STATUS_INVALID_HANDLE;
    std::lock_guard<std::mutex> OpGuard(KeyEntry->OpMutex);
    if (!KeyEntry->RealHandle) return STATUS_INVALID_HANDLE;
    return Fn(KeyEntry->RealHandle, dwFlags);
}

NTSTATUS h_BCryptHash(PVOID hAlgorithm, PUCHAR pbSecret, ULONG cbSecret, PUCHAR pbInput, ULONG cbInput, PUCHAR pbOutput, ULONG cbOutput) {
    using FnT = NTSTATUS(WINAPI*)(PVOID, PUCHAR, ULONG, PUCHAR, ULONG, PUCHAR, ULONG);
    auto Fn = GetBcryptFn<FnT>("BCryptHash");
    if (!Fn) return STATUS_NOT_IMPLEMENTED;
    if (!IsValidCngLen(cbSecret) || !IsValidCngLen(cbInput) || !IsValidCngLen(cbOutput))
        return STATUS_INVALID_PARAMETER;
    auto AlgEntry = LookupCngHandle(hAlgorithm, CngHandleKind::Algorithm);
    if (!AlgEntry) return STATUS_INVALID_HANDLE;
    uc_engine* Uc = GetActiveUc();
    std::vector<uint8_t> SecBuf(cbSecret > 0 ? cbSecret : 1u, 0);
    std::vector<uint8_t> InBuf(cbInput > 0 ? cbInput : 1u, 0);
    std::vector<uint8_t> OutBuf(cbOutput > 0 ? cbOutput : 1u, 0);
    if (cbSecret > 0 && (!pbSecret || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbSecret, SecBuf.data(), cbSecret)))
        return STATUS_INVALID_PARAMETER;
    if (cbInput > 0 && (!pbInput || !UnicornMem::ReadGuestBytes(Uc, (uint64_t)pbInput, InBuf.data(), cbInput)))
        return STATUS_INVALID_PARAMETER;
    if (cbOutput > 0 && !pbOutput) return STATUS_INVALID_PARAMETER;
    NTSTATUS St;
    {
        std::lock_guard<std::mutex> OpGuard(AlgEntry->OpMutex);
        if (!AlgEntry->RealHandle) return STATUS_INVALID_HANDLE;
        St = Fn(AlgEntry->RealHandle,
            cbSecret > 0 ? SecBuf.data() : nullptr, cbSecret,
            cbInput > 0 ? InBuf.data() : nullptr, cbInput,
            cbOutput > 0 ? OutBuf.data() : nullptr, cbOutput);
    }
    if (St >= 0 && cbOutput > 0) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)pbOutput, OutBuf.data(), cbOutput);
    }
    return St;
}

} // namespace

namespace CngBcrypt {

void Register() {
    if (!GetBcryptDll()) return;
    Provider::AddFuncImpl("BCryptOpenAlgorithmProvider", h_BCryptOpenAlgorithmProvider);
    Provider::AddFuncImpl("BCryptCloseAlgorithmProvider", h_BCryptCloseAlgorithmProvider);
    Provider::AddFuncImpl("BCryptGetProperty", h_BCryptGetProperty);
    Provider::AddFuncImpl("BCryptSetProperty", h_BCryptSetProperty);
    Provider::AddFuncImpl("BCryptCreateHash", h_BCryptCreateHash);
    Provider::AddFuncImpl("BCryptHashData", h_BCryptHashData);
    Provider::AddFuncImpl("BCryptFinishHash", h_BCryptFinishHash);
    Provider::AddFuncImpl("BCryptDestroyHash", h_BCryptDestroyHash);
    Provider::AddFuncImpl("BCryptDuplicateHash", h_BCryptDuplicateHash);
    Provider::AddFuncImpl("BCryptGenRandom", h_BCryptGenRandom);
    Provider::AddFuncImpl("BCryptGenerateSymmetricKey", h_BCryptGenerateSymmetricKey);
    Provider::AddFuncImpl("BCryptEncrypt", h_BCryptEncrypt);
    Provider::AddFuncImpl("BCryptDecrypt", h_BCryptDecrypt);
    Provider::AddFuncImpl("BCryptDestroyKey", h_BCryptDestroyKey);
    Provider::AddFuncImpl("BCryptImportKeyPair", h_BCryptImportKeyPair);
    Provider::AddFuncImpl("BCryptVerifySignature", h_BCryptVerifySignature);
    Provider::AddFuncImpl("BCryptSignHash", h_BCryptSignHash);
    Provider::AddFuncImpl("BCryptExportKey", h_BCryptExportKey);
    Provider::AddFuncImpl("BCryptGenerateKeyPair", h_BCryptGenerateKeyPair);
    Provider::AddFuncImpl("BCryptFinalizeKeyPair", h_BCryptFinalizeKeyPair);
    Provider::AddFuncImpl("BCryptHash", h_BCryptHash);
    Logger::Log("{GRN}CNG BCrypt isolated wrappers: registered 21 functions{RESET}\n");
}

void ResetAll() {
    std::vector<std::shared_ptr<CngEntry>> ToClose;
    {
        std::lock_guard<std::mutex> Guard(g_CngMu);
        ToClose.reserve(g_CngHandles.size());
        for (auto& [GuestH, Entry] : g_CngHandles) {
            (void)GuestH;
            if (Entry) ToClose.push_back(std::move(Entry));
        }
        g_CngHandles.clear();
        g_NextCngHandle = 0xBC000001ULL;
    }
    auto FnCloseAlg = GetBcryptFn<NTSTATUS(WINAPI*)(PVOID, ULONG)>("BCryptCloseAlgorithmProvider");
    auto FnDestHash = GetBcryptFn<NTSTATUS(WINAPI*)(PVOID)>("BCryptDestroyHash");
    auto FnDestKey = GetBcryptFn<NTSTATUS(WINAPI*)(PVOID)>("BCryptDestroyKey");
    // Pass 1: destroy dependent Hash and Key handles before closing Algorithm providers.
    for (auto& E : ToClose) {
        if (E->Kind == CngHandleKind::Algorithm) continue;
        std::lock_guard<std::mutex> OpGuard(E->OpMutex);
        if (!E->RealHandle) continue;
        if (E->Kind == CngHandleKind::Hash && FnDestHash) FnDestHash(E->RealHandle);
        else if (E->Kind == CngHandleKind::Key && FnDestKey) FnDestKey(E->RealHandle);
        E->RealHandle = nullptr;
    }
    // Pass 2: close Algorithm providers.
    for (auto& E : ToClose) {
        if (E->Kind != CngHandleKind::Algorithm) continue;
        std::lock_guard<std::mutex> OpGuard(E->OpMutex);
        if (!E->RealHandle) continue;
        if (FnCloseAlg) FnCloseAlg(E->RealHandle, 0);
        E->RealHandle = nullptr;
    }
}

} // namespace CngBcrypt
