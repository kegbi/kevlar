#pragma once

#include <PEMapper/pefile.h>

#include "host/providers/ntoskrnl_provider.h"
#include "host/providers/provider.h"
#include "host/providers/static_export_provider.h"
#include "host/config/config.h"

#include "core/object/handle_manager.h"
#include "include/nt_define.h"
#include <Logger/Logger.h>

#include "core/loader/environment.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"

using fnFreeCall = uint64_t(__fastcall*)(...);

template <typename... Params>
static NTSTATUS __NtRoutine(const char* Name, Params&&... params) {
    auto fn = (fnFreeCall)GetProcAddress(GetModuleHandleA("ntdll.dll"), Name);
    if (!fn) return (NTSTATUS)0xC00000BBL;
    return fn(std::forward<Params>(params)...);
}

template<typename T>
static T* UcPtr(T* MaybeUcPtr) {
    if (!MaybeUcPtr) return nullptr;
    return (T*)UnicornMem::ResolveGuestToHost((uint64_t)MaybeUcPtr);
}

template<typename T>
static T* UcPtrSafe(T* MaybeUcPtr, T& LocalBuf) {
    if (!MaybeUcPtr) return nullptr;
    auto Host = (T*)UnicornMem::ResolveGuestToHost((uint64_t)MaybeUcPtr);
    if (Host) return Host;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Uc && uc_mem_read(Uc, (uint64_t)MaybeUcPtr, &LocalBuf, sizeof(T)) == UC_ERR_OK)
        return &LocalBuf;
    return nullptr;
}

static OBJECT_ATTRIBUTES TranslateObjAttr(OBJECT_ATTRIBUTES* UcOa, OBJECT_ATTRIBUTES& LocalOa, UNICODE_STRING& LocalName) {
    memset(&LocalOa, 0, sizeof(LocalOa));
    memset(&LocalName, 0, sizeof(LocalName));
    if (!UcOa) return LocalOa;
    auto HostOa = UcPtr(UcOa);
    if (!HostOa) return LocalOa;
    LocalOa = *HostOa;
    LocalOa.RootDirectory = nullptr;
    LocalOa.Attributes &= ~0x200;
    LocalOa.SecurityDescriptor = nullptr;
    LocalOa.SecurityQualityOfService = nullptr;
    if (HostOa->ObjectName) {
        auto HostName = UcPtr(HostOa->ObjectName);
        if (HostName) {
            LocalName = *HostName;
            LocalName.Buffer = LocalName.Buffer ? UcPtr(LocalName.Buffer) : nullptr;
            LocalOa.ObjectName = &LocalName;
        } else {
            LocalOa.ObjectName = nullptr;
        }
    }
    return LocalOa;
}

static void RewriteSystemRootPath(OBJECT_ATTRIBUTES& Oa, UNICODE_STRING& Name, std::wstring& Storage) {
    if (!Oa.ObjectName || !Oa.ObjectName->Buffer) return;
    std::wstring Path(Oa.ObjectName->Buffer, Oa.ObjectName->Length / sizeof(wchar_t));
    bool Changed = false;
    if (_wcsnicmp(Path.c_str(), L"\\SystemRoot\\", 12) == 0) {
        Storage = L"\\??\\C:\\Windows\\" + Path.substr(12);
        Changed = true;
    } else if (_wcsnicmp(Path.c_str(), L"SystemRoot\\", 11) == 0) {
        Storage = L"\\??\\C:\\Windows\\" + Path.substr(11);
        Changed = true;
    }
    if (Changed) {
        Name.Buffer = (PWSTR)Storage.c_str();
        Name.Length = (USHORT)(Storage.size() * sizeof(wchar_t));
        Name.MaximumLength = Name.Length + sizeof(wchar_t);
        Oa.ObjectName = &Name;
    }
}

static inline bool RewriteDumpMiniportAlias(OBJECT_ATTRIBUTES& Oa, UNICODE_STRING& Name, std::wstring& Storage) {
    if (!Oa.ObjectName || !Oa.ObjectName->Buffer || Oa.ObjectName->Length == 0) return false;
    std::wstring Path(Oa.ObjectName->Buffer, Oa.ObjectName->Length / sizeof(wchar_t));
    size_t Slash = Path.find_last_of(L'\\');
    std::wstring Dir = (Slash == std::wstring::npos) ? L"" : Path.substr(0, Slash + 1);
    std::wstring Fname = (Slash == std::wstring::npos) ? Path : Path.substr(Slash + 1);
    if (_wcsnicmp(Fname.c_str(), L"dump_", 5) != 0) return false;
    std::wstring Mapped;
    if (_wcsicmp(Fname.c_str(), L"dump_dumpfve.sys") == 0) {
        Mapped = L"fvevol.sys";
    } else if (_wcsnicmp(Fname.c_str(), L"dump_dump", 9) == 0 && Fname.size() > 9) {
        Mapped = Fname.substr(9);
    } else if (Fname.size() > 5) {
        Mapped = Fname.substr(5);
    } else {
        return false;
    }
    Storage = Dir + Mapped;
    Name.Buffer = (PWSTR)Storage.c_str();
    Name.Length = (USHORT)(Storage.size() * sizeof(wchar_t));
    Name.MaximumLength = Name.Length + sizeof(wchar_t);
    Oa.ObjectName = &Name;
    return true;
}

static inline uint64_t KevlarCurrentCallerRva() {
    if (auto Uc = UnicornThread::GetCurrentEngine()) {
        uint64_t Rsp = 0, RetRip = 0;
        if (uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp) == UC_ERR_OK &&
            uc_mem_read(Uc, Rsp, &RetRip, 8) == UC_ERR_OK) {
            if (RetRip >= DRIVER_BASE_UC && RetRip < DRIVER_BASE_UC + 0x10000000ULL)
                return RetRip - DRIVER_BASE_UC;
        }
    }
    return 0;
}

#define NtQuerySystemInformation(...) __NtRoutine("NtQuerySystemInformation", __VA_ARGS__)
