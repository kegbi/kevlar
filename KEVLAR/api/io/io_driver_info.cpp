#include "include/common.h"
#include "api/io/io_device.h"
#include "core/loader/kernel_structs.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include <cstddef>
#include <string>

namespace {

constexpr NTSTATUS kStatusSuccess = 0x00000000L;
constexpr NTSTATUS kStatusAccessViolation = static_cast<NTSTATUS>(0xC0000005L);
constexpr NTSTATUS kStatusInvalidParameter = static_cast<NTSTATUS>(0xC000000DL);
constexpr NTSTATUS kStatusInsufficientResources = static_cast<NTSTATUS>(0xC000009AL);
constexpr wchar_t kDriversPrefix[] = L"\\SystemRoot\\System32\\drivers\\";
constexpr size_t kMaxFullPathChars = 32766;

void TrimTrailingNulls(std::wstring& S) {
    while (!S.empty() && S.back() == L'\0') {
        S.pop_back();
    }
}

std::wstring BuildDriverSystemPath(const std::wstring& RawName) {
    std::wstring Base = RawName;
    TrimTrailingNulls(Base);
    size_t Slash = Base.find_last_of(L"\\/");
    if (Slash != std::wstring::npos) {
        Base = Base.substr(Slash + 1);
    }
    if (Base.empty()) {
        return {};
    }
    if (Base.find(L'.') == std::wstring::npos) {
        Base += L".sys";
    }
    return std::wstring(kDriversPrefix) + Base;
}

} // namespace

NTSTATUS h_IoQueryFullDriverPath(_DRIVER_OBJECT* DriverObject, PUNICODE_STRING FullPath) {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) {
        Uc = UnicornEmu::PrimaryEngine;
    }

    if (!FullPath) {
        return kStatusInvalidParameter;
    }

    UNICODE_STRING Empty{};
    const uint64_t FullPathUc = reinterpret_cast<uint64_t>(FullPath);
    if (!UnicornMem::WriteGuestBytes(Uc, FullPathUc, &Empty, sizeof(Empty))) {
        return kStatusInvalidParameter;
    }

    if (!DriverObject) {
        return kStatusInvalidParameter;
    }

    _DRIVER_OBJECT DrvObj{};
    const uint64_t DrvObjUc = reinterpret_cast<uint64_t>(DriverObject);
    if (!UnicornMem::ReadGuestBytes(Uc, DrvObjUc, &DrvObj, sizeof(DrvObj))) {
        return kStatusInvalidParameter;
    }

    std::wstring FullPathW;

    // Priority 1: DriverSection->FullDllName
    if (DrvObj.DriverSection != nullptr) {
        const uint64_t LdrUc = reinterpret_cast<uint64_t>(DrvObj.DriverSection);
        std::wstring Candidate;
        if (UnicornMem::ReadGuestUnicodeString(
                Uc, LdrUc + offsetof(KLDR_DATA_TABLE_ENTRY, FullDllName), Candidate, 512)) {
            TrimTrailingNulls(Candidate);
            if (!Candidate.empty()) {
                FullPathW = std::move(Candidate);
            }
        }
    }

    // Fallback 1: DriverSection->BaseDllName
    if (FullPathW.empty() && DrvObj.DriverSection != nullptr) {
        const uint64_t LdrUc = reinterpret_cast<uint64_t>(DrvObj.DriverSection);
        std::wstring BaseName;
        if (UnicornMem::ReadGuestUnicodeString(
                Uc, LdrUc + offsetof(KLDR_DATA_TABLE_ENTRY, BaseDllName), BaseName, 512)) {
            FullPathW = BuildDriverSystemPath(BaseName);
        }
    }

    // Fallback 2: DriverObject->DriverName
    if (FullPathW.empty()) {
        std::wstring DrvName;
        if (UnicornMem::ReadGuestUnicodeString(
                Uc, DrvObjUc + offsetof(_DRIVER_OBJECT, DriverName), DrvName, 512)) {
            FullPathW = BuildDriverSystemPath(DrvName);
        }
    }

    // Fallback 3: Global DriverBaseName or driver.sys
    if (FullPathW.empty()) {
        if (!DriverBaseName.empty()) {
            FullPathW = BuildDriverSystemPath(DriverBaseName);
        }
        if (FullPathW.empty()) {
            FullPathW = std::wstring(kDriversPrefix) + L"driver.sys";
        }
    }

    if (FullPathW.size() > kMaxFullPathChars) {
        FullPathW.resize(kMaxFullPathChars);
    }

    const size_t AllocBytes = (FullPathW.size() + 1) * sizeof(wchar_t);
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, AllocBytes, 'pDoI');
    if (!BufUc) {
        return kStatusInsufficientResources;
    }

    if (!UnicornMem::WriteGuestBytes(Uc, BufUc, FullPathW.c_str(), AllocBytes)) {
        UnicornMem::FreePool(Uc, BufUc);
        return kStatusAccessViolation;
    }

    UNICODE_STRING Out{};
    Out.Length = static_cast<USHORT>(FullPathW.size() * sizeof(wchar_t));
    Out.MaximumLength = static_cast<USHORT>(AllocBytes);
    Out.Buffer = reinterpret_cast<PWSTR>(BufUc);
    if (!UnicornMem::WriteGuestBytes(Uc, FullPathUc, &Out, sizeof(Out))) {
        UnicornMem::FreePool(Uc, BufUc);
        return kStatusAccessViolation;
    }

    return kStatusSuccess;
}
