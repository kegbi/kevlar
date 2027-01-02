#pragma once

#include <unicorn/unicorn.h>
#include <unicorn/x86.h>
#include <atomic>
#include <string>
#include <unordered_map>
#include <vector>
#include <mutex>
#include <shared_mutex>
#include <windows.h>

#define DRIVER_BASE_UC        0xFFFFF80100000000ULL
#define SENTINEL_BASE_UC      0xFFFF800000000000ULL
#define POOL_BASE_UC          0xFFFFB00000000000ULL
#define STACK_BASE_UC         0xFFFFA70000000000ULL
#define STACK_SIZE_UC         0x200000ULL
#define KPCR_BASE_UC          0xFFFFF80200000000ULL
#define KPRCB_BASE_UC         0xFFFFF80200010000ULL
#define ETHREAD_BASE_UC       0xFFFFF80200020000ULL
#define EPROCESS_BASE_UC      0xFFFFF80200030000ULL
#define DRIVER_OBJ_BASE_UC    0xFFFFF80200040000ULL
#define REGISTRY_PATH_BASE_UC 0xFFFFF80200050000ULL
#define LDR_ENTRIES_BASE_UC   0xFFFFF80200060000ULL
#define KPCR_LOCK_ARRAY_UC    0xFFFFF80200090000ULL
#define KPCR_LOCK_QUEUE_UC    0xFFFFF802000A0000ULL
#define DATA_EXPORTS_BASE_UC  0xFFFFF80200100000ULL
#define KUSD_BASE_UC          0xFFFFF78000000000ULL
#define KUSD_USER_BASE_UC     0x000000007FFE0000ULL
#define HYPERVISOR_SHARED_PAGE_BASE_UC 0xFFFFF78000001000ULL
#define HYPERSPACE_BASE_UC    0xFFFFF70000000000ULL
#define HYPERSPACE_SIZE_UC    0x200000ULL
#define GDT_BASE_UC           0xFFFFF70000400000ULL
#define IDT_BASE_UC           0xFFFFF70000401000ULL
#define SYSMOD_BASE_UC        0xFFFFF80300000000ULL
#define USERMODE_MAPPING_BASE 0x0000000010000000ULL
#define SENTINEL_RANGE_SIZE   0x100000ULL
#define SENTINEL_RET_ADDR     (SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 0x020ULL)
#define CFG_STUB_PAGE_UC      (SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE)
#define CFG_STUB_PAGE_SIZE    0x1000ULL
#define CFG_CHECK_STUB_UC     (CFG_STUB_PAGE_UC + 0x020ULL)
#define CFG_DISPATCH_STUB_UC  (CFG_STUB_PAGE_UC + 0x030ULL)
#define WHP_NESTED_VMMCALL_STUB_UC (CFG_STUB_PAGE_UC + 0x040ULL)
#define EXCEPTION_TRAMPOLINE_UC (SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 0x100)

class PEFile;

struct StubEntry {
    std::string Name;
    PVOID HostFunc;
    uint64_t SentinelAddr;
    bool IsPassthrough;
    uint8_t ReturnWidth = 8;
    bool IsChkstk = false;
    bool LogCallstack = false;
    bool IsUnimplStub = false;
};

struct SentinelReuseKey {
    std::string Name;
    PVOID HostFunc = nullptr;
    bool IsPassthrough = false;

    bool operator==(const SentinelReuseKey& Other) const noexcept {
        return HostFunc == Other.HostFunc &&
               IsPassthrough == Other.IsPassthrough &&
               Name == Other.Name;
    }
};

struct SentinelReuseKeyHash {
    size_t operator()(const SentinelReuseKey& K) const noexcept {
        size_t H = std::hash<std::string>{}(K.Name);
        size_t HPtr = std::hash<uintptr_t>{}(reinterpret_cast<uintptr_t>(K.HostFunc));
        H ^= HPtr + 0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
        H ^= (K.IsPassthrough ? 0x1ULL : 0x0ULL) + 0x9e3779b97f4a7c15ULL + (H << 6) + (H >> 2);
        return H;
    }
};

struct MemoryRegion {
    uint64_t UcBase;
    uint64_t Size;
    void* HostPtr;
    std::string Name;
    uint32_t Perms;
};

namespace UnicornEmu {

extern uc_engine* PrimaryEngine;
extern uint64_t NextSentinelAddr;
extern uint64_t NextSysModAddr;
extern uint64_t NextStubModAddr;
extern std::unordered_map<uint64_t, StubEntry> SentinelMap;
extern std::unordered_map<SentinelReuseKey, uint64_t, SentinelReuseKeyHash> SentinelByKey;
extern std::vector<MemoryRegion> MappedRegions;

struct SysModInfo {
    uint64_t UcBase;
    uint64_t Size;
    std::string Name;
    PEFile* Pe;
};

extern std::vector<SysModInfo> MappedSysMods;

struct SysModFuncEntry {
    uint64_t UcBase;
    uint64_t Size;
    std::string ModName;
    std::string FuncName;
    PVOID HostFunc;
    bool IsPassthrough;
    bool IsKnown;
};

extern std::unordered_map<uint64_t, SysModFuncEntry> SysModFuncCache;
extern std::mutex SysModFuncCacheLock;

void BuildSysModFuncCache();
bool LookupCachedSysModFunc(uint64_t Addr, std::string& OutFuncName, bool& OutIsKnown);
extern std::shared_mutex EngineLock;
extern std::shared_mutex RegionsLock;
extern std::atomic<uint64_t> RegionsEraseEpoch;
extern std::atomic<uint64_t> RegionsMutationEpoch;
inline void NotifyMappedRegionsMutated() noexcept {
    RegionsMutationEpoch.fetch_add(1, std::memory_order_release);
}
extern uint64_t VirtualTsc;
extern uint64_t TscIncrement;

extern std::atomic<int64_t> HookTimeAccumulated;
extern int64_t EmulationStartQpc;
extern int64_t EmulationStartSystemTime;
extern int64_t QpcFrequency;
extern double TscPerQpcTick;
extern std::mutex UcMapLock;

void InitTimingSpoofing();

inline constexpr uint32_t kTransientTcgBufferSize = 8u * 1024u * 1024u;

bool Initialize();
void Shutdown();
uc_engine* CreateEngine(uint32_t TcgBufferSizeBytes = 32u * 1024u * 1024u);
void SetupHooks(uc_engine* Uc);
void SetupGdt(uc_engine* Uc);
void SetupIdt(uc_engine* Uc);
void RefreshIdtForNtoskrnl(uc_engine* Uc = nullptr);
void SetupSegmentRegisters(uc_engine* Uc);
void SetupControlRegisters(uc_engine* Uc);
void SetupMsrs(uc_engine* Uc);
uint64_t AllocateSentinel(const char* FuncName, PVOID HostFunc, bool IsPassthrough = false);
void BuildSentinelIat(PEFile* Module, uint64_t TargetBaseUc = DRIVER_BASE_UC);
uint64_t GetEffectiveLockQueueBaseUc();
void ResolveDelayImports(PEFile* Module, uint64_t TargetBaseUc = DRIVER_BASE_UC);
void InitImageLoadConfig(uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, bool UpdateSecurityCookieProvider);
void ApplyPeSectionProtections(uc_engine* Uc, uint64_t UcBase, uint64_t AlignedImageSize, const uint8_t* HostBase, bool EnforceInUnicorn = true);
void CleanupLoadedModules();
uint64_t MapRegion(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, const char* Name);
uint64_t MapRegionPtr(uc_engine* Uc, uint64_t UcAddr, uint64_t Size, uint32_t Perms, void* HostPtr, const char* Name);
uint64_t MapDriverImage(PEFile* Driver, uint64_t DesiredBase);
uint64_t MapSystemModule(PEFile* Module, const char* Name);
void InstallSysModExecHook(uc_engine* Uc = nullptr);
uint64_t MapStubModule(const char* Name, uint64_t ClaimedImageSize);
uint64_t MapKernelStructs();
uint64_t MapKuserSharedData();
uint64_t MapDataExports();
void PatchSystemModuleExports();
void ResolveNtoskrnlIat(uc_engine* Uc = nullptr);
bool StartEmulation(uc_engine* Uc, uint64_t EntryPoint);
bool ResumeEmulationFromSnapshot(uc_engine* Uc, uint64_t ResumeRip);
void StopEmulation(uc_engine* Uc);
void StopAllActiveTransientEngines();
void DrainTransientEnginePool();
void StopTransientEnginesForOsTid(DWORD OsTid);
std::string DisassembleAt(uc_engine* Uc, uint64_t Addr);

namespace Hooks {

void OnSentinelExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnSysModExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
bool OnMemFetchUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemReadUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemWriteUnmapped(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
bool OnMemAccessProt(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnInterrupt(uc_engine* Uc, uint32_t IntNo, void* UserData);
void OnSyscall(uc_engine* Uc, void* UserData);
uint32_t OnIn(uc_engine* Uc, uint32_t Port, int Size, void* UserData);
void OnOut(uc_engine* Uc, uint32_t Port, int Size, uint32_t Value, void* UserData);
void OnCpuid(uc_engine* Uc, void* UserData);
void OnDriverTrace(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnDrvObjRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnModuleListRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnNtoskrnlRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnKusdRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnSysModRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnRdtsc(uc_engine* Uc, void* UserData);
void OnRdmsr(uc_engine* Uc, void* UserData);
void OnWrmsr(uc_engine* Uc, void* UserData);
void OnMsrFallback(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnFocusedTrace(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnStackWrite(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnDivWatch(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnSseAlignCheck(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);
void OnVmEnter(uc_engine* Uc, void* UserData);
void OnVmExit(uc_engine* Uc, void* UserData);
void OnHypervisorSharedPageRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnBootEnvRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);
void OnCodeIntegrityRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData);

}

struct PendingSseFault {
    bool Active;
    uint64_t FaultRip;
    uint64_t MemAddr;
    uint32_t ExceptionCode;
};

struct PendingSehResume {
    bool Active;
    uint64_t TargetRip;
    bool ResetCpuOldException;
    bool FlushTbBeforeResume = false;
};

PendingSseFault& GetPendingSseFault();
uint64_t GetMsrValue(uc_engine* Uc, uint32_t MsrId);
void SetMsrValue(uint32_t MsrId, uint64_t Val);
uint8_t GetEngineIrql(uc_engine* Uc);
void SetEngineIrql(uc_engine* Uc, uint8_t Irql);
void ClearEngineIrql(uc_engine* Uc);
bool TryGetMsrValue(uc_engine* Uc, uint32_t MsrId, uint64_t& OutVal);
bool TrySetMsrValue(uc_engine* Uc, uint32_t MsrId, uint64_t Val);
void SetEngineMsrValue(uc_engine* Uc, uint32_t MsrId, uint64_t Val);
void ClearEngineMsrs(uc_engine* Uc);
void ExportMsrSnapshot(
    uc_engine* Uc,
    std::vector<std::pair<uint32_t, uint64_t>>& OutGlobalMsrs,
    std::vector<std::pair<uint32_t, uint64_t>>& OutEngineMsrs,
    std::vector<std::pair<uint32_t, int64_t>>& OutMsrBiases);
void ImportMsrSnapshot(
    uc_engine* Uc,
    const std::vector<std::pair<uint32_t, uint64_t>>& GlobalMsrs,
    const std::vector<std::pair<uint32_t, uint64_t>>& EngineMsrs,
    const std::vector<std::pair<uint32_t, int64_t>>& MsrBiases);
class GuestCallbackSession {
public:
    explicit GuestCallbackSession(
        uint8_t TargetIrql = 0xFF,
        uint32_t TargetCpu = 0xFFFFFFFFu,
        uint64_t StackSize = 0x40000ULL);
    ~GuestCallbackSession();
    GuestCallbackSession(const GuestCallbackSession&) = delete;
    GuestCallbackSession& operator=(const GuestCallbackSession&) = delete;

    bool IsReady() const { return CallUc != nullptr; }
    uc_engine* GetEngine() const { return CallUc; }
    uint8_t GetExitIrql() const;

    bool Call(
        uint64_t RoutineUc,
        uint64_t Arg1,
        uint64_t Arg2 = 0,
        uint64_t Arg3 = 0,
        uint64_t Arg4 = 0,
        int NumArgs = 1,
        uint64_t* OutRax = nullptr,
        uint64_t Arg5 = 0,
        uint64_t Arg6 = 0,
        uint64_t Arg7 = 0);

private:
    uc_engine* CallerEngine = nullptr;
    uc_engine* DrSyncEngine = nullptr;
    uc_engine* CallUc = nullptr;
    void* StackHost = nullptr;
    uint8_t* CallKpcr = nullptr;
    uint64_t AlignedStackSize = 0;
    uint64_t StackBaseUc = 0;
    uint64_t StackTopLimitUc = 0;
    uint64_t CallKpcrUc = 0;
    uint64_t PreCallPteEpoch = 0;
    uint64_t SeenProtEpoch = 0;
    uint64_t SeenCr3Epoch = 0;
    uint8_t EffectiveIrql = 0;
    uc_hook DirtyWriteHook = 0;
};

bool InvokeGuestFunction(
    uint64_t RoutineUc,
    uint64_t Arg1,
    uint64_t Arg2 = 0,
    uint64_t Arg3 = 0,
    uint64_t Arg4 = 0,
    int NumArgs = 1,
    uint64_t* OutRax = nullptr,
    uint8_t TargetIrql = 0xFF,
    uint32_t TargetCpu = 0xFFFFFFFFu,
    uint64_t StackSize = 0x40000ULL,
    uint64_t Arg5 = 0,
    uint64_t Arg6 = 0,
    uint8_t* OutExitIrql = nullptr,
    uint64_t Arg7 = 0);
uint32_t ReadSyntheticPciConfigBytes(uint32_t Bus, uint32_t Dev, uint32_t Func, uint32_t Offset, void* OutBuf, uint32_t Length);
void ResetPortIoState();
PendingSehResume& GetPendingSehResume();
bool ConsumePendingSehResume(uc_engine* Uc, uint64_t& OutTargetRip);
void ClassifyGpException(uc_engine* Uc, uint64_t Rip, uint32_t& OutCode, uint64_t& OutFaultAddr, uint64_t& OutAccessType);
extern bool DiagnosticHooksEnabled;
extern bool SehDispatchEnabled;
extern bool ModuleReadLoggingEnabled;
extern bool IntelCpuSpoofEnabled;
extern bool RdmsrInsnHookSupported;
extern bool WrmsrInsnHookSupported;
extern bool MsrCodeInterceptEnabled;
extern std::atomic<uint64_t> LastObservedRip;
extern std::atomic<bool> IntelPtMsrActive;
extern std::atomic<DWORD> PrimaryEngineActiveTid;

inline bool IsPrimaryEngineSafeOnCurrentThread() {
    DWORD Active = PrimaryEngineActiveTid.load(std::memory_order_acquire);
    return Active == 0 || Active == GetCurrentThreadId();
}

void UpdateKusdTimeValues();

void InstallDriverTrace(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize);
void InstallDivWatch(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize);
void InstallSseAlignCheck(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize);
void InstallFocusedTrace(uc_engine* Uc, uint64_t Start, uint64_t End);
void InstallStackWriteWatch(uc_engine* Uc, uint64_t WatchAddr, uint64_t WatchSize);
void InitMsrStore();
void InstallWatchpoints(uc_engine* Uc);
void ScanAndHookFastTcgPrivilegedSites(uc_engine* Uc, uint64_t ImageBase, uint64_t ImageSize = 0);
void CloseModReadLog();

extern std::atomic<uint64_t> KstructWatchEpoch;
void RegisterKstructWatch(uc_engine* Uc, uint64_t BaseUc, uint64_t Size, const std::string& Name, bool InstallHookRegion = true);
void RegisterKstructWatchHookRegion(uc_engine* Uc, uint64_t BaseUc, uint64_t Size);
void UnregisterKstructWatch(uint64_t BaseUc);
void SyncKstructWatchesOnEngine(uc_engine* Uc);
void ClearEngineKstructWatches(uc_engine* Uc);
void ResetKstructWatches();

}
