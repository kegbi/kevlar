#pragma once

#include <unicorn/unicorn.h>
#include <windows.h>
#include <atomic>
#include <unordered_map>
#include <mutex>
#include <cstdint>
#include <iosfwd>
#include <string>

struct _ETHREAD;

#define THREAD_STACK_SIZE_UC 0x40000ULL

struct ThreadContext {
    uc_engine* Engine = nullptr;
    HANDLE HostThread = nullptr;
    DWORD HostThreadId = 0;
    uint64_t ThreadId = 0;
    uint64_t StackBase = 0;
    uint64_t StackSize = 0;
    void* StackHostPtr = nullptr;
    uint64_t KpcrUcAddr = 0;
    uint8_t* KpcrHostPtr = nullptr;
    uint64_t EthreadUcAddr = 0;
    _ETHREAD* EthreadHostPtr = nullptr;
    uint64_t StartRoutine = 0;
    uint64_t StartContext = 0;
    uint64_t OwnerPid = 4;
    std::atomic<bool> NotifyOnExit{ false };
    std::atomic<bool> HideFromDebugger{ false };
    NTSTATUS ExitStatus = 0;
    std::atomic<bool> Terminated{ false };
    std::atomic<bool> ForceAbort{ false };
    std::atomic<bool> Finished{ false };
    std::atomic<uint32_t> ActiveWhpVp{ 0xFFFFFFFFu };
    uint32_t WorkerCpuNum = 0;
    bool Running = false;
};

struct ThreadStartInfo {
    uc_engine* Engine;
    uint64_t StartRoutine;
    uint64_t StartContext;
    ThreadContext* Context;
    uint64_t Arg2;
    uint64_t Arg3;
    uint64_t Arg4;
    int NumArgs;
    uint32_t WorkerCpuNum = 0;
};

namespace UnicornThread {

extern std::unordered_map<DWORD, ThreadContext*> ThreadMap;
extern std::unordered_map<uint64_t, ThreadContext*> ThreadByIdMap;
extern std::mutex ThreadLock;
extern std::atomic<uint32_t> ActiveRunningWorkerCount;
extern uint64_t NextThreadId;
extern uint64_t NextEthreadAddr;
extern uint64_t NextStackAddr;

ThreadContext* Create(uint64_t StartRoutine, uint64_t StartContext, PHANDLE OutHandle, uint64_t OwnerPid = 4, bool FireThreadNotify = false);
ThreadContext* CreateEx(uint64_t StartRoutine, uint64_t Arg1, uint64_t Arg2, uint64_t Arg3, uint64_t Arg4, PHANDLE OutHandle, bool StartSuspended = false);
void Resume(ThreadContext* Ctx);
void Terminate(ThreadContext* Ctx, NTSTATUS ExitStatus);
ThreadContext* GetCurrent();
ThreadContext* SetCurrentTlsContext(ThreadContext* NewCtx);
bool IsCurrentForceAborted();
ThreadContext* FindByThreadId(uint64_t ThreadId);
_ETHREAD* GetCurrentEthread();
uint64_t GetCurrentEthreadUc();
uc_engine* GetCurrentEngine();
uc_engine* SetTempEngineOverride(uc_engine* NewEngine);
void ExportSnapshot(std::ostream& Out);
void ResetSnapshotThreads();
void ImportSnapshotRow(uint64_t ThreadId, uint64_t EthreadUc, uint64_t OwnerPid, uint64_t StartRoutine = 0, uint64_t StartContext = 0);
uint32_t TickWorkers(uint64_t FilterTid, uint64_t ExplicitStartVa, uint64_t ExplicitCtx, uint32_t TimeoutMs, uint32_t& OutCompleted);

struct ScopedEngineOverride {
    uc_engine* Prev = nullptr;
    explicit ScopedEngineOverride(uc_engine* NewEngine) { Prev = SetTempEngineOverride(NewEngine); }
    ~ScopedEngineOverride() { SetTempEngineOverride(Prev); }
};

struct ScopedTlsContext {
    ThreadContext* Prev = nullptr;
    explicit ScopedTlsContext(ThreadContext* NewCtx) { Prev = SetCurrentTlsContext(NewCtx); }
    ~ScopedTlsContext() { SetCurrentTlsContext(Prev); }
};

struct ScopedActiveWorker {
    ScopedActiveWorker() { ActiveRunningWorkerCount.fetch_add(1, std::memory_order_acq_rel); }
    ~ScopedActiveWorker() { ActiveRunningWorkerCount.fetch_sub(1, std::memory_order_release); }
};

}
