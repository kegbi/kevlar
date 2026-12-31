#include "core/runtime/subsystem_registry.h"

#include <cstring>
#include <mutex>
#include <vector>

namespace SubsystemRegistry {
namespace {

struct Entry {
    const char* Name = nullptr;
    ResetFn Fn = nullptr;
};

std::mutex gRegistryLock;
std::vector<Entry> gEntries;

} // namespace

void RegisterReset(const char* Name, ResetFn Fn) {
    if (!Name || !Fn) {
        return;
    }
    std::lock_guard<std::mutex> Guard(gRegistryLock);
    for (const auto& Existing : gEntries) {
        if (Existing.Name && std::strcmp(Existing.Name, Name) == 0) {
            return;
        }
    }
    gEntries.push_back(Entry{ Name, Fn });
}

void ResetAll() {
    std::vector<Entry> Snapshot;
    {
        std::lock_guard<std::mutex> Guard(gRegistryLock);
        Snapshot = gEntries;
    }
    for (auto It = Snapshot.rbegin(); It != Snapshot.rend(); ++It) {
        if (It->Fn) {
            It->Fn();
        }
    }
}

size_t RegisteredCount() {
    std::lock_guard<std::mutex> Guard(gRegistryLock);
    return gEntries.size();
}

void ClearForTest() {
    std::lock_guard<std::mutex> Guard(gRegistryLock);
    gEntries.clear();
}

} // namespace SubsystemRegistry
