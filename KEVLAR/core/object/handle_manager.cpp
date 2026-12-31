#include "core/object/handle_manager.h"
#include <cstdio>
#include <istream>
#include <ostream>
#include <string>
#include <unordered_set>
#include <windows.h>

static std::unordered_map<uintptr_t, uintptr_t> HandleMap;
static std::unordered_map<uintptr_t, uintptr_t> ReverseHandleMap;
static std::unordered_set<uintptr_t> OwnedHostHandles;
std::shared_mutex HandleManager::HandleLock;

namespace TimerManager {
    std::unordered_map<_KTIMER*, uint64_t> timer_manager;
    std::mutex TimerLock;
}

namespace MutexManager {
    std::unordered_map<uintptr_t, uint64_t> mutex_manager;
    std::mutex MutexLock;
}

void HandleManager::RegisterOwnedHostHandle(void* HostHandle) {
    if (!HostHandle || HostHandle == INVALID_HANDLE_VALUE)
        return;
    std::unique_lock<std::shared_mutex> Guard(HandleLock);
    OwnedHostHandles.insert((uintptr_t)HostHandle);
}

bool HandleManager::IsOwnedHostHandle(void* HostHandle) {
    if (!HostHandle || HostHandle == INVALID_HANDLE_VALUE)
        return false;
    std::shared_lock<std::shared_mutex> Guard(HandleLock);
    return OwnedHostHandles.count((uintptr_t)HostHandle) != 0;
}

void HandleManager::UnregisterOwnedHostHandle(void* HostHandle) {
    if (!HostHandle || HostHandle == INVALID_HANDLE_VALUE)
        return;
    std::unique_lock<std::shared_mutex> Guard(HandleLock);
    OwnedHostHandles.erase((uintptr_t)HostHandle);
}

bool HandleManager::AddMap(uintptr_t kernelObject, uintptr_t umHandle) {
    std::unique_lock<std::shared_mutex> Guard(HandleLock);
    auto [It, Inserted] = HandleMap.try_emplace(kernelObject, umHandle);
    if (!Inserted)
        return false;
    if (umHandle != 0 && kernelObject >= 0xFFFF000000000000ULL)
        ReverseHandleMap[umHandle] = kernelObject;
    return true;
}

void HandleManager::SetMap(uintptr_t kernelObject, uintptr_t umHandle) {
    std::unique_lock<std::shared_mutex> Guard(HandleLock);
    auto PrevIt = HandleMap.find(kernelObject);
    if (PrevIt != HandleMap.end() && PrevIt->second != 0 && PrevIt->second != umHandle) {
        ReverseHandleMap.erase(PrevIt->second);
    }
    HandleMap[kernelObject] = umHandle;
    if (umHandle != 0 && kernelObject >= 0xFFFF000000000000ULL)
        ReverseHandleMap[umHandle] = kernelObject;
}

uintptr_t HandleManager::RemoveMap(uintptr_t kernelObject) {
    std::unique_lock<std::shared_mutex> Guard(HandleLock);
    auto It = HandleMap.find(kernelObject);
    if (It == HandleMap.end())
        return 0;
    uintptr_t Um = It->second;
    HandleMap.erase(It);
    if (Um != 0)
        ReverseHandleMap.erase(Um);
    return Um;
}

uintptr_t HandleManager::GetHandle(uintptr_t kernelObject) {
    std::shared_lock<std::shared_mutex> Guard(HandleLock);
    auto It = HandleMap.find(kernelObject);
    return (It != HandleMap.end()) ? It->second : 0;
}

uintptr_t HandleManager::GetKernelObject(uintptr_t umHandle) {
    if (!umHandle)
        return 0;
    std::shared_lock<std::shared_mutex> Guard(HandleLock);
    auto It = ReverseHandleMap.find(umHandle);
    return (It != ReverseHandleMap.end()) ? It->second : 0;
}

void HandleManager::ExportSnapshotRows(std::ostream& Out, uint32_t& OutCount) {
    OutCount = 0;
    std::shared_lock<std::shared_mutex> Guard(HandleLock);
    char Buf[96] = {};
    for (const auto& [Obj, Um] : HandleMap) {
        if (Um != 0 && OwnedHostHandles.count(Um) != 0)
            continue;
        snprintf(Buf, sizeof(Buf), "0x%llx\t0x%llx\n", (unsigned long long)Obj, (unsigned long long)Um);
        Out << Buf;
        OutCount++;
    }
}

bool HandleManager::ImportSnapshotRows(std::istream& In, uint32_t ExpectedCount) {
    std::string Line;
    std::vector<std::pair<uintptr_t, uintptr_t>> Rows;
    while (std::getline(In, Line)) {
        if (!Line.empty() && Line.back() == '\r') Line.pop_back();
        if (Line.empty() || Line[0] == '#') continue;
        size_t Tab = Line.find('\t');
        if (Tab == std::string::npos) return false;
        uintptr_t Obj = (uintptr_t)_strtoui64(Line.substr(0, Tab).c_str(), nullptr, 16);
        uintptr_t Um = (uintptr_t)_strtoui64(Line.substr(Tab + 1).c_str(), nullptr, 16);
        Rows.emplace_back(Obj, Um);
    }
    if ((uint32_t)Rows.size() != ExpectedCount)
        return false;
    std::unique_lock<std::shared_mutex> Guard(HandleLock);
    for (const auto& [Obj, Um] : Rows) {
        if (Um != 0 && OwnedHostHandles.count(Um) != 0)
            continue;
        auto PrevIt = HandleMap.find(Obj);
        if (PrevIt != HandleMap.end() && PrevIt->second != 0 && PrevIt->second != Um) {
            ReverseHandleMap.erase(PrevIt->second);
        }
        HandleMap[Obj] = Um;
        if (Um != 0 && Obj >= 0xFFFF000000000000ULL) {
            ReverseHandleMap[Um] = Obj;
        }
    }
    return true;
}
