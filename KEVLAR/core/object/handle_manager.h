#pragma once
#include <cstdint>
#include <iosfwd>
#include <unordered_map>
#include <mutex>
#include <shared_mutex>
#include "include/ntoskrnl_struct.h"

namespace HandleManager {
    extern std::shared_mutex HandleLock;
    bool AddMap(uintptr_t, uintptr_t);
    void SetMap(uintptr_t, uintptr_t);
    uintptr_t RemoveMap(uintptr_t);
    uintptr_t GetHandle(uintptr_t);
    uintptr_t GetKernelObject(uintptr_t);
    void RegisterOwnedHostHandle(void* HostHandle);
    bool IsOwnedHostHandle(void* HostHandle);
    void UnregisterOwnedHostHandle(void* HostHandle);
    void ExportSnapshotRows(std::ostream& Out, uint32_t& OutCount);
    bool ImportSnapshotRows(std::istream& In, uint32_t ExpectedCount);
} // namespace HandleManager

#pragma comment(lib, "Onecore.lib")

namespace TimerManager {
    extern std::unordered_map<_KTIMER*, uint64_t> timer_manager;
    extern std::mutex TimerLock;
}

namespace MutexManager {
    extern std::unordered_map<uintptr_t, uint64_t> mutex_manager;
    extern std::mutex MutexLock;
}