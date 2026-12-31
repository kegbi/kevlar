#pragma once

#include <windows.h>
#include <Zydis/Zydis.h>
#include <atomic>
#include <cstdint>
#include <string>

extern ZydisFormatter GlobalFormatter;
namespace UnicornEmu { extern ZydisDecoder Decoder; }
extern void* SentinelMemory;
extern void* GdtMemory;
extern void* IdtMemory;
extern void* KpcrBlock;
extern void* EthreadBlock;
extern void* EprocessBlock;
extern void* DrvObjBlock;
extern void* RegPathBlock;
extern void* KusdBlock;
extern void* HyperspaceBlock;
extern void* HypervisorSharedPageBlock;
extern std::atomic<bool> KusdThreadRunning;
extern HANDLE KusdStopEvent;
extern HANDLE KusdThread;

extern std::atomic<int> DrvObjReadCount;
extern std::atomic<int> ModListReadCount;
extern std::atomic<int> NtoskrnlReadCount;
extern std::atomic<int> NtoskrnlCodeReadCount;
extern std::atomic<int> NtoskrnlEdataReadCount;
extern std::atomic<int> NtoskrnlDataReadCount;
extern std::atomic<int> NtoskrnlGapReadCount;
extern std::atomic<int> NtoskrnlNoModCount;
extern std::atomic<int> NtoskrnlHdrReadCount;
extern std::atomic<int> NtoskrnlRdataReadCount;
extern std::atomic<int> NtoskrnlPdataReadCount;
extern std::atomic<int> NtoskrnlIdataReadCount;
extern std::atomic<int> NtoskrnlGfidsReadCount;

struct HdrReadEntry { uint64_t Rva; int Size; uint64_t Val; uint64_t Rip; };
extern HdrReadEntry HdrRingBuf[64];
extern std::atomic<int> HdrRingIdx;
extern std::atomic<int> HdrFirstLogged;

extern std::atomic<int> DrvSelfReadCount;
extern std::atomic<int> DrvSelfHdrReadCount;
extern std::atomic<int> DrvSelfIatReadCount;

struct EdataReadEntry { uint64_t Rva; int Size; uint64_t Val; uint64_t Rip; };
extern EdataReadEntry EdataRingBuf[32];
extern std::atomic<int> EdataRingIdx;

struct OrdReadEntry { uint64_t NameRva; uint16_t Ordinal; uint32_t FuncRva; uint64_t Rip; };
extern OrdReadEntry OrdRingBuf[64];
extern std::atomic<int> OrdRingIdx;
extern std::atomic<int> OrdinalReadCount;
extern std::atomic<int> FuncAddrReadCount;
extern std::atomic<int> EdataFirstLogged;
extern std::atomic<int> KusdReadCount;
extern std::atomic<int> KusdTimingLogCount;
extern std::atomic<int> SysModReadCount;

struct HypervisorSharedPageLogEntry {
    uint64_t Rip;
    uint64_t ReadOffset;
    int Size;
    uint64_t Value;
};
extern HypervisorSharedPageLogEntry HypervisorSharedPageLog[256];
extern std::atomic<int> HypervisorSharedPageLogIdx;
extern std::atomic<int> HypervisorSharedPageReadCount;

struct BootEnvLogEntry {
    uint64_t Rip;
    uint64_t ReadOffset;
    int Size;
    uint64_t Value;
};
extern BootEnvLogEntry BootEnvLog[128];
extern std::atomic<int> BootEnvLogIdx;
extern std::atomic<int> BootEnvReadCount;

struct CodeIntegrityLogEntry {
    uint64_t Rip;
    uint64_t ReadOffset;
    int Size;
    uint64_t Value;
};
extern CodeIntegrityLogEntry CodeIntegrityLog[128];
extern std::atomic<int> CodeIntegrityLogIdx;
extern std::atomic<int> CodeIntegrityReadCount;
extern std::atomic<int> TotalInterruptCount;
extern std::atomic<int> InterruptCounts[256];

static constexpr int RIP_RING_SIZE = 4096;
struct RipRaxEntry { uint64_t Rip; uint64_t Rax; };
extern RipRaxEntry RipRingBuf[RIP_RING_SIZE];
extern std::atomic<int> RipRingIdx;
extern std::atomic<uint64_t> RipRingTotal;

struct SysModCallEntry {
    uint64_t CallerRip;
    uint64_t FuncAddr;
    uint64_t RetVal;
    const char* FuncName;
};
static constexpr int SYSMOD_RING_SIZE = 64;
extern SysModCallEntry SysModRing[SYSMOD_RING_SIZE];
extern std::atomic<int> SysModRingIdx;

namespace UnicornEmu {
    void InstallDiagTraceAndWatchHooks(uc_engine* Uc);
    void InstallBatchExecutionHooks(uc_engine* Uc);
    std::string MapSystemDllAlias(const std::string& LowerDll);
    bool ResolveExportByNameOrOrdinal(
        const std::string& DllName,
        const std::string& FuncOrOrdName,
        std::string& OutResolvedModLower,
        std::string& OutResolvedFuncName,
        uint64_t& OutTargetUcAddr,
        int Depth = 0);
    uint64_t AllocateSentinelLocked(const char* FuncName, PVOID HostFunc, bool IsPassthrough = false);
    void ClearSentinelSlots();
    const StubEntry* LookupSentinelSlot(uint64_t Addr);
    void ClearSysModMissCache();
    bool IsSysModMissCached(uint64_t Addr);
    void RecordSysModMiss(uint64_t Addr);
    const char* TryResolveSysModExport(
        const UnicornEmu::SysModInfo& Mod,
        uint64_t Rva,
        std::string& ResolvedExportName);
    void FlushBatchTelemetry();
    uint64_t AllocateOrReuseSentinel(const char* Key, PVOID HostFunc, bool IsPassthrough = false);
}
