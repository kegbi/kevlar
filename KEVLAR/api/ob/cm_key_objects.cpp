#include "include/unaligned_io.h"
#include "cm_callback.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include <cstring>
#include <mutex>
#include <shared_mutex>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint32_t kCmKeyBodySize = 0x40u;
constexpr uint32_t kCmKeyBodyTag = 'bKmC';

struct CmKeyObjectEntry {
    uint64_t KeyObjUc = 0;
    HANDLE Handle = nullptr;
    std::wstring NtPath;
    int32_t RefCount = 1;
    std::unordered_map<int64_t, uint64_t> CookieContexts;
};

std::mutex gCmKeyObjMu;
std::unordered_map<uint64_t, CmKeyObjectEntry> gKeyObjsByUc;
std::unordered_map<uintptr_t, uint64_t> gHandleToKeyObjUc;
std::unordered_set<uint64_t> gAllocatedIdExNames;

inline bool IsOwnedPoolBase(uint64_t Va) {
    if (!Va) return false;
    std::shared_lock<std::shared_mutex> Guard(UnicornMem::PoolLock);
    auto It = UnicornMem::Allocations.find(Va);
    return It != UnicornMem::Allocations.end() && It->second.OwnsHostPtr;
}

inline uc_engine* CurrentUc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

inline void SafeFreePool(uc_engine* Uc, uint64_t Va) {
    if (Va && IsOwnedPoolBase(Va)) {
        UnicornMem::FreePool(Uc ? Uc : CurrentUc(), Va);
    }
}

uint64_t AllocateGuestUnicodeString(uc_engine* Uc, const std::wstring& Text) {
    if (!Uc) return 0;
    size_t StrBytes = Text.size() * sizeof(wchar_t);
    size_t Total = sizeof(UNICODE_STRING) + StrBytes + sizeof(wchar_t);
    uint64_t UsUc = UnicornMem::AllocatePoolWithTag(Uc, Total, 'nCmK');
    auto* UsHost = UsUc ? (UNICODE_STRING*)UnicornMem::UcToHost(UsUc) : nullptr;
    if (!UsHost) {
        SafeFreePool(Uc, UsUc);
        return 0;
    }
    memset(UsHost, 0, Total);
    uint64_t BufUc = UsUc + sizeof(UNICODE_STRING);
    if (StrBytes > 0) {
        memcpy((uint8_t*)UsHost + sizeof(UNICODE_STRING), Text.data(), StrBytes);
    }
    UsHost->Length = (USHORT)StrBytes;
    UsHost->MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    UsHost->Buffer = (PWSTR)BufUc;
    return UsUc;
}

} // namespace

namespace CmKeyObjects {

uint64_t GetOrCreateKeyObject(HANDLE KeyHandle, const std::wstring& NtPath) {
    if (KeyHandle) {
        std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
        auto Hit = gHandleToKeyObjUc.find((uintptr_t)KeyHandle);
        if (Hit != gHandleToKeyObjUc.end()) {
            auto Oit = gKeyObjsByUc.find(Hit->second);
            if (Oit != gKeyObjsByUc.end()) {
                if (Oit->second.NtPath.empty() && !NtPath.empty()) {
                    Oit->second.NtPath = NtPath;
                }
                return Hit->second;
            }
        }
    }

    auto* Uc = CurrentUc();
    if (!Uc) return 0;
    uint64_t KeyObjUc = UnicornMem::AllocatePoolWithTag(Uc, kCmKeyBodySize, kCmKeyBodyTag);
    auto* BodyHost = KeyObjUc ? (uint8_t*)UnicornMem::UcToHost(KeyObjUc) : nullptr;
    if (!BodyHost) {
        SafeFreePool(Uc, KeyObjUc);
        return 0;
    }
    memset(BodyHost, 0, kCmKeyBodySize);
    WriteLe<uint32_t>(BodyHost + 0x00, static_cast<uint32_t>(0x6B793032u)); // '20yk' (_CM_KEY_BODY Type marker)
    WriteLe<uint64_t>(BodyHost + 0x08, static_cast<uint64_t>((uint64_t)(uintptr_t)KeyHandle));

    bool Duplicate = false;
    uint64_t WinnerUc = KeyObjUc;
    {
        std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
        if (KeyHandle) {
            auto Hit = gHandleToKeyObjUc.find((uintptr_t)KeyHandle);
            if (Hit != gHandleToKeyObjUc.end() && gKeyObjsByUc.find(Hit->second) != gKeyObjsByUc.end()) {
                WinnerUc = Hit->second;
                Duplicate = true;
            }
        }
        if (!Duplicate) {
            gKeyObjsByUc[KeyObjUc] = CmKeyObjectEntry{ KeyObjUc, KeyHandle, NtPath, 1, {} };
            if (KeyHandle) {
                gHandleToKeyObjUc[(uintptr_t)KeyHandle] = KeyObjUc;
            }
        }
    }
    if (Duplicate) {
        SafeFreePool(Uc, KeyObjUc);
    }
    return WinnerUc;
}

uint64_t LookupKeyObjectByHandle(HANDLE KeyHandle) {
    if (!KeyHandle) return 0;
    std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
    auto It = gHandleToKeyObjUc.find((uintptr_t)KeyHandle);
    return (It != gHandleToKeyObjUc.end()) ? It->second : 0;
}

bool LookupKeyObjectPath(uint64_t ObjectOrHandle, std::wstring& OutPath, uint64_t& OutKeyObjUc) {
    OutPath.clear();
    OutKeyObjUc = 0;
    if (!ObjectOrHandle) return false;
    std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
    if (auto Oit = gKeyObjsByUc.find(ObjectOrHandle); Oit != gKeyObjsByUc.end()) {
        OutKeyObjUc = Oit->first;
        OutPath = Oit->second.NtPath;
        return true;
    }
    if (auto Hit = gHandleToKeyObjUc.find((uintptr_t)ObjectOrHandle); Hit != gHandleToKeyObjUc.end()) {
        if (auto Oit = gKeyObjsByUc.find(Hit->second); Oit != gKeyObjsByUc.end()) {
            OutKeyObjUc = Oit->first;
            OutPath = Oit->second.NtPath;
            return true;
        }
    }
    return false;
}

void ReleaseKeyHandle(HANDLE KeyHandle) {
    if (!KeyHandle) return;
    uint64_t ToFree = 0;
    {
        std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
        auto Hit = gHandleToKeyObjUc.find((uintptr_t)KeyHandle);
        if (Hit == gHandleToKeyObjUc.end()) return;
        uint64_t KeyObjUc = Hit->second;
        gHandleToKeyObjUc.erase(Hit);
        auto Oit = gKeyObjsByUc.find(KeyObjUc);
        if (Oit != gKeyObjsByUc.end()) {
            Oit->second.RefCount--;
            if (Oit->second.RefCount <= 0) {
                ToFree = KeyObjUc;
                gKeyObjsByUc.erase(Oit);
            }
        }
    }
    if (ToFree) SafeFreePool(CurrentUc(), ToFree);
}

uint64_t GetObjectContext(uint64_t KeyObjUc, int64_t Cookie) {
    if (!KeyObjUc || !Cookie) return 0;
    std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
    auto Oit = gKeyObjsByUc.find(KeyObjUc);
    if (Oit == gKeyObjsByUc.end()) return 0;
    auto Cit = Oit->second.CookieContexts.find(Cookie);
    return (Cit != Oit->second.CookieContexts.end()) ? Cit->second : 0;
}

void SetObjectContext(uint64_t KeyObjUc, int64_t Cookie, uint64_t NewCtxUc, uint64_t* OutOldCtxUc) {
    if (OutOldCtxUc) *OutOldCtxUc = 0;
    if (!KeyObjUc || !Cookie) return;
    std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
    auto Oit = gKeyObjsByUc.find(KeyObjUc);
    if (Oit == gKeyObjsByUc.end()) return;
    auto Cit = Oit->second.CookieContexts.find(Cookie);
    if (Cit != Oit->second.CookieContexts.end()) {
        if (OutOldCtxUc) *OutOldCtxUc = Cit->second;
    }
    if (NewCtxUc) {
        Oit->second.CookieContexts[Cookie] = NewCtxUc;
    } else if (Cit != Oit->second.CookieContexts.end()) {
        Oit->second.CookieContexts.erase(Cit);
    }
}

void PurgeCookieContexts(int64_t Cookie) {
    if (!Cookie) return;
    std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
    for (auto& [_, Ent] : gKeyObjsByUc) {
        Ent.CookieContexts.erase(Cookie);
    }
}

void ResetAll() {
    std::vector<uint64_t> Pools;
    {
        std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
        for (const auto& [Uc, _] : gKeyObjsByUc) Pools.push_back(Uc);
        for (uint64_t UsUc : gAllocatedIdExNames) Pools.push_back(UsUc);
        gKeyObjsByUc.clear();
        gHandleToKeyObjUc.clear();
        gAllocatedIdExNames.clear();
    }
    auto* Uc = CurrentUc();
    for (uint64_t P : Pools) SafeFreePool(Uc, P);
}

} // namespace CmKeyObjects

NTSTATUS h_CmCallbackGetKeyObjectID(PLARGE_INTEGER Cookie, PVOID Object, PULONG_PTR ObjectID, PUNICODE_STRING* ObjectName) {
    (void)Cookie;
    if (!Object) return STATUS_INVALID_PARAMETER;
    std::wstring Path;
    uint64_t KeyObjUc = 0;
    if (!CmKeyObjects::LookupKeyObjectPath((uint64_t)Object, Path, KeyObjUc)) {
        return STATUS_INVALID_PARAMETER;
    }
    if (ObjectID) {
        if (auto* HostId = UcPtr(ObjectID)) *HostId = (ULONG_PTR)KeyObjUc;
    }
    if (ObjectName) {
        auto* HostOut = UcPtr(ObjectName);
        if (!HostOut) return STATUS_INVALID_PARAMETER;
        uint64_t UsUc = AllocateGuestUnicodeString(CurrentUc(), Path);
        if (!UsUc) return (NTSTATUS)0xC000009AL;
        {
            std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
            gAllocatedIdExNames.insert(UsUc);
        }
        *HostOut = (PUNICODE_STRING)UsUc;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_CmCallbackGetKeyObjectIDEx(PLARGE_INTEGER Cookie, PVOID Object, PULONG_PTR ObjectID, PUNICODE_STRING* ObjectName, ULONG Flags) {
    (void)Flags;
    return h_CmCallbackGetKeyObjectID(Cookie, Object, ObjectID, ObjectName);
}

void h_CmCallbackReleaseKeyObjectIDEx(PUNICODE_STRING ObjectName) {
    uint64_t UsUc = (uint64_t)ObjectName;
    if (!UsUc) return;
    bool Owned = false;
    {
        std::lock_guard<std::mutex> Guard(gCmKeyObjMu);
        auto It = gAllocatedIdExNames.find(UsUc);
        if (It != gAllocatedIdExNames.end()) {
            gAllocatedIdExNames.erase(It);
            Owned = true;
        }
    }
    if (Owned) SafeFreePool(CurrentUc(), UsUc);
}

NTSTATUS h_CmSetCallbackObjectContext(PVOID Object, PLARGE_INTEGER Cookie, PVOID NewContext, PVOID* OldContext) {
    auto* HostCookie = Cookie ? UcPtr(Cookie) : nullptr;
    if (!Object || !HostCookie || HostCookie->QuadPart == 0) return STATUS_INVALID_PARAMETER;
    std::wstring Path;
    uint64_t KeyObjUc = 0;
    if (!CmKeyObjects::LookupKeyObjectPath((uint64_t)Object, Path, KeyObjUc)) {
        return STATUS_INVALID_PARAMETER;
    }
    uint64_t OldVal = 0;
    CmKeyObjects::SetObjectContext(KeyObjUc, HostCookie->QuadPart, (uint64_t)NewContext, OldContext ? &OldVal : nullptr);
    if (OldContext) {
        if (auto* HostOld = UcPtr(OldContext)) *HostOld = (PVOID)OldVal;
    }
    return STATUS_SUCCESS;
}

void h_CmGetCallbackVersion(PULONG Major, PULONG Minor) {
    if (Major) {
        if (auto* HostMaj = UcPtr(Major)) *HostMaj = 1u;
    }
    if (Minor) {
        if (auto* HostMin = UcPtr(Minor)) *HostMin = 1u;
    }
}
