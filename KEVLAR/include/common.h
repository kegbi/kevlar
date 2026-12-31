#pragma once

#include <PEMapper/pefile.h>

#include "host/providers/ntoskrnl_provider.h"
#include "host/providers/provider.h"
#include "host/providers/static_export_provider.h"
#include "host/config/config.h"

#include "core/object/handle_manager.h"
#include "include/nt_define.h"
#include "include/unaligned_io.h"
#include <Logger/Logger.h>

#include "core/loader/environment.h"
#include "core/loader/nt_path_helpers.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"

using fnFreeCall = uint64_t(__fastcall*)(...);

template <typename... Params>
inline NTSTATUS __NtRoutine(const char* Name, Params&&... params) {
    auto fn = (fnFreeCall)GetProcAddress(GetModuleHandleA("ntdll.dll"), Name);
    if (!fn) return (NTSTATUS)0xC00000BBL;
    return fn(std::forward<Params>(params)...);
}

template<typename T>
inline T* UcPtr(T* MaybeUcPtr) {
    if (!MaybeUcPtr) return nullptr;
    return (T*)UnicornMem::ResolveGuestToHost((uint64_t)MaybeUcPtr);
}

template<typename T>
inline T* UcPtrSafe(T* MaybeUcPtr, T& LocalBuf) {
    if (!MaybeUcPtr) return nullptr;
    auto Host = (T*)UnicornMem::ResolveGuestToHost((uint64_t)MaybeUcPtr);
    if (Host) return Host;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Uc && uc_mem_read(Uc, (uint64_t)MaybeUcPtr, &LocalBuf, sizeof(T)) == UC_ERR_OK)
        return &LocalBuf;
    return nullptr;
}

inline uint64_t KevlarCurrentCallerRva() {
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
