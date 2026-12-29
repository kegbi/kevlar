#pragma once

#include "host/config/mini_json.h"
#include <cstdint>
#include <filesystem>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_set>
#include <vector>
#include <windows.h>
#include <unicorn/unicorn.h>

namespace KevlarSnapshot::detail {

struct CtxMemTraceState {
    uint64_t BaseUc = 0;
    uint32_t Size = 0;
    uint32_t Count = 0;
    uint32_t MaxLogs = 160;
    uint32_t DataCount = 0;
    uint32_t UsrCount = 0;
    uint32_t TextBbCount = 0;
    std::mutex Mutex;
    std::unordered_set<uint64_t> SeenKeys;
    std::unordered_set<uint64_t> SeenDataKeys;
    std::unordered_set<uint64_t> SeenUsrKeys;
    std::unordered_set<uint64_t> SeenTextBbs;
};

struct DrvWriteWatchState {
    bool Enabled = false;
    uint64_t LoRva = 0;
    uint64_t HiRva = 0;
    bool WatchList = false;
    uint64_t ListRva = 0;
    std::mutex Mutex;
    uint32_t Count = 0;
    std::unordered_set<uint64_t> Seen;
};

extern std::shared_ptr<CtxMemTraceState> g_ActiveReplayTrace;
extern DrvWriteWatchState g_DrvWriteWatch;
extern std::vector<uc_hook> g_ReplayHooks;

void SetActiveReplayTrace(std::shared_ptr<CtxMemTraceState> Trace);
void InstallReplayTraceHooks(void* UcEnginePtr);
void RemoveReplayTraceHooks(void* UcEnginePtr);
void CtxMemTraceCb(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void* UserData);
bool TryHandleFltReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq);
bool TryHandleNetReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq);
bool TryHandleObReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq);
bool TryHandleSysReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq);

#pragma pack(push, 1)
struct SnapshotExtV4 {
    uint32_t ExtMagic; // 0x3456534B ("KSV4")
    uint32_t Reserved0;
    uint64_t DriverFileSize;
    uint8_t  DriverSha256[32];
    uint64_t Cr0;
    uint64_t Cr4;
    uint64_t Efer;
    uint64_t GdtrBase;
    uint32_t GdtrLimit;
    uint32_t Reserved1;
    uint64_t IdtrBase;
    uint32_t IdtrLimit;
    uint32_t PoolMetaCount;
    uint32_t HandleMetaCount;
    uint32_t ObjDirMetaCount;
};
#pragma pack(pop)

inline constexpr uint32_t kSnapshotExtV4Magic = 0x3456534Bu;

struct SnapshotRegionEntry {
    uint64_t Begin = 0;
    uint64_t Size = 0;
    uint32_t Perms = 0;
    std::string FileName;
};

bool ComputeDriverFileSha256(const std::string& Path, uint64_t& OutSize, uint8_t OutSha256[32]);
bool IsSafeSnapshotLeafFilename(const std::filesystem::path& Root, const std::string& Name);
void CaptureV4SysRegs(uc_engine* Uc, SnapshotExtV4& Ext);
void RestoreV4SysRegs(uc_engine* Uc, const SnapshotExtV4& Ext);
bool SaveSnapshotV4Sidecars(const std::filesystem::path& Root, uint32_t& OutPoolCount, uint32_t& OutHandleCount, uint32_t& OutObjDirCount);
bool LoadSnapshotV4Sidecars(const std::filesystem::path& Root, uint32_t ExpectedPoolCount, uint32_t ExpectedHandleCount, uint32_t ExpectedObjDirCount);
bool RestoreSnapshotRegionsCoalesced(uc_engine* Uc, const std::filesystem::path& Root,
    const std::vector<SnapshotRegionEntry>& RegionEntries, uint32_t& OutRestored);

} // namespace KevlarSnapshot::detail
