#include "include/common.h"
#include "ps_process.h"
#include "api/nt/nt_memory.h"
#include "api/ob/ob_object.h"
#include "core/exec/timing_spoof.h"
#include "core/loader/os_layout.h"
#include "core/memory/guest_page_tables.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <unordered_map>
#include <mutex>

_ETHREAD* h_KeGetCurrentThread();
static void EnsureSyntheticProcessList();

static std::mutex FakeProcessLock;
static std::unordered_map<uint64_t, uint64_t> FakeProcessMap;

PVOID h_PsGetProcessWow64Process(_EPROCESS* Process) {
    if (!Process)
        return nullptr;
    auto HostProc = UcPtr(Process);
    if (!HostProc)
        return nullptr;
    Logger::Log("{CYN}\tRequesting WoW64 for process : %llx (id : %llx){RESET}\n", (const PVOID)Process, OsLayout::GetProcessId(HostProc));
    auto* Wow64 = OsLayout::GetProcessWoW64(HostProc);
    if (!Wow64)
        return nullptr;
    auto HostWow = (uint64_t*)UcPtr(Wow64);
    return HostWow ? (PVOID)(*HostWow) : (PVOID)Wow64;
}

static std::unordered_map<uint64_t, uint64_t> FakeThreadMap;
static std::unordered_map<uint64_t, uint64_t> FakeTebByPid;
static constexpr uint64_t THREAD_MAP_MISS = (uint64_t)-1;

static uint64_t PopulateSyntheticUserTebLocked(uc_engine* Uc, uint64_t Pid, uint64_t Tid, uint64_t PebUc) {
    if (!Uc) return 0;
    const uint64_t Key = Pid ? Pid : 4ULL;
    uint64_t TebUc = 0;
    auto It = FakeTebByPid.find(Key);
    if (It != FakeTebByPid.end() && It->second != 0 && UnicornMem::IsTracked(It->second)) {
        TebUc = It->second;
    } else {
        void* Buf = _aligned_malloc(0x2000, 0x1000);
        if (!Buf) return 0;
        memset(Buf, 0, 0x2000);
        TebUc = UnicornMem::AllocateUsermode(Uc, 0x2000, Buf);
        if (!TebUc) {
            _aligned_free(Buf);
            return 0;
        }
        FakeTebByPid[Key] = TebUc;
    }
    if (auto* HostTeb = (uint8_t*)UnicornMem::UcToHost(TebUc)) {
        WriteLe<uint64_t>(HostTeb + 0x08, static_cast<uint64_t>(0x0000007F00100000ULL)); // NtTib.StackBase
        WriteLe<uint64_t>(HostTeb + 0x10, static_cast<uint64_t>(0x0000007F000F0000ULL)); // NtTib.StackLimit
        WriteLe<uint64_t>(HostTeb + 0x30, static_cast<uint64_t>(TebUc));                 // NtTib.Self
        WriteLe<uint64_t>(HostTeb + 0x40, static_cast<uint64_t>(Key));                   // ClientId.UniqueProcess
        WriteLe<uint64_t>(HostTeb + 0x48, static_cast<uint64_t>(Tid ? Tid : 8ULL));      // ClientId.UniqueThread
        if (PebUc != 0) {
            WriteLe<uint64_t>(HostTeb + 0x60, static_cast<uint64_t>(PebUc));             // ProcessEnvironmentBlock
        }
    }
    return TebUc;
}

uint64_t EnsureSyntheticUserTeb(uc_engine* Uc, uint64_t Pid, uint64_t Tid, uint64_t PebUc) {
    if (!Uc) Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return 0;
    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    return PopulateSyntheticUserTebLocked(Uc, Pid, Tid, PebUc);
}

PVOID h_PsGetThreadTeb(_ETHREAD* Thread) {
    if (!Thread) return nullptr;
    auto* HostThread = UcPtr(Thread);
    return HostThread ? HostThread->Tcb.Teb : nullptr;
}

NTSTATUS LookupThreadByThreadIdInternal(HANDLE ThreadId, PVOID* HostThread) {
    if (!HostThread)
        return STATUS_INVALID_PARAMETER;

    if (ThreadId == (HANDLE)4) {
        *HostThread = (PVOID)ETHREAD_BASE_UC;
        return 0;
    }

    uint64_t Tid = (uint64_t)(uintptr_t)ThreadId;
    if (auto* SpawnedCtx = UnicornThread::FindByThreadId(Tid)) {
        *HostThread = (PVOID)SpawnedCtx->EthreadUcAddr;
        return STATUS_SUCCESS;
    }
    if (Tid != 8) {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        auto It = FakeThreadMap.find(Tid);
        if (It != FakeThreadMap.end() && It->second != THREAD_MAP_MISS) {
            *HostThread = (PVOID)It->second;
            return 0;
        }
        *HostThread = nullptr;
        return (NTSTATUS)0xC000000B;
    }

    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        auto It = FakeThreadMap.find(Tid);
        if (It != FakeThreadMap.end()) {
            if (It->second == THREAD_MAP_MISS) {
                *HostThread = nullptr;
                return (NTSTATUS)0xC000000B;
            }
            *HostThread = (PVOID)It->second;
            return 0;
        }
    }

    auto Uc = UnicornThread::GetCurrentEngine();
    uint64_t UcAddr = UnicornMem::AllocateVariable(Uc, sizeof(_ETHREAD), "FakeETHREAD");
    if (!UcAddr) {
        *HostThread = nullptr;
        return STATUS_INVALID_PARAMETER;
    }

    auto HostEthread = (_ETHREAD*)UnicornMem::UcToHost(UcAddr);
    memset(HostEthread, 0, sizeof(_ETHREAD));
    HostEthread->Tcb.Header.Type = 6;
    OsLayout::SetThreadCid(HostEthread, 4, Tid);
    HostEthread->Tcb.Process = (_KPROCESS*)EPROCESS_BASE_UC;
    HostEthread->Tcb.ApcState.Process = (_KPROCESS*)EPROCESS_BASE_UC;
    HostEthread->Tcb.State = 1;
    HostEthread->Tcb.MiscFlags |= 0x4400; // SystemThread | ApcQueueable

    uint64_t ThreadWlh = UcAddr + offsetof(_ETHREAD, Tcb.Header.WaitListHead);
    HostEthread->Tcb.Header.WaitListHead.Flink = (PLIST_ENTRY)ThreadWlh;
    HostEthread->Tcb.Header.WaitListHead.Blink = (PLIST_ENTRY)ThreadWlh;
    uint64_t ApcList0 = UcAddr + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]);
    HostEthread->Tcb.ApcState.ApcListHead[0].Flink = (PLIST_ENTRY)ApcList0;
    HostEthread->Tcb.ApcState.ApcListHead[0].Blink = (PLIST_ENTRY)ApcList0;
    uint64_t ApcList1 = UcAddr + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]);
    HostEthread->Tcb.ApcState.ApcListHead[1].Flink = (PLIST_ENTRY)ApcList1;
    HostEthread->Tcb.ApcState.ApcListHead[1].Blink = (PLIST_ENTRY)ApcList1;

    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        FakeThreadMap[Tid] = UcAddr;
    }

    *HostThread = (PVOID)UcAddr;
    Logger::Log("{GRY}\tPsLookupThreadByThreadId: TID %llu -> fake ETHREAD 0x%llx{RESET}\n", Tid, UcAddr);
    return 0;
}

NTSTATUS h_PsLookupThreadByThreadId(HANDLE ThreadId, PVOID* Thread) {
    auto HostThread = Thread ? UcPtr(Thread) : nullptr;
    if (!HostThread)
        return STATUS_INVALID_PARAMETER;
    return LookupThreadByThreadIdInternal(ThreadId, HostThread);
}

HANDLE h_PsGetThreadId(_ETHREAD* Thread) {
    if (Thread) {
        auto HostThread = UcPtr(Thread);
        return HostThread ? OsLayout::GetThreadCidThread(HostThread) : nullptr;
    }
    return 0;
}

_PEB* h_PsGetProcessPeb(_EPROCESS* process) {
    if (!process) return nullptr;
    auto HostProc = UcPtr(process);
    return HostProc ? OsLayout::GetProcessPeb(HostProc) : nullptr;
}

HANDLE h_PsGetProcessInheritedFromUniqueProcessId(_EPROCESS* Process) {
    if (!Process) return nullptr;
    auto HostProc = UcPtr(Process);
    return HostProc ? OsLayout::GetParentProcessId(HostProc) : nullptr;
}

LONGLONG h_PsGetProcessCreateTimeQuadPart(_EPROCESS* process) {
    if (!process) return GetBootSystemTime100Ns();
    auto HostProc = UcPtr(process);
    Logger::Log("{GRY}\t\tTrying to get creation time for %llx{RESET}\n", (const void*)process);
    return HostProc ? OsLayout::GetProcessCreateTime(HostProc) : GetBootSystemTime100Ns();
}

NTSTATUS LookupProcessByProcessIdInternal(HANDLE ProcessId, _EPROCESS** HostProcess) {
    if (!HostProcess)
        return STATUS_INVALID_PARAMETER;
    *HostProcess = nullptr;
    if (ProcessId == (HANDLE)4) {
        *HostProcess = (_EPROCESS*)EPROCESS_BASE_UC;
        return STATUS_SUCCESS;
    }

    EnsureSyntheticProcessList();
    uint64_t Pid = (uint64_t)ProcessId;
    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        auto It = FakeProcessMap.find(Pid);
        if (It != FakeProcessMap.end() && It->second != 0) {
            *HostProcess = (_EPROCESS*)It->second;
            return STATUS_SUCCESS;
        }
    }

    return (NTSTATUS)0xC000000BL; // STATUS_INVALID_CID
}

NTSTATUS h_PsLookupProcessByProcessId(HANDLE ProcessId, _EPROCESS** Process) {
    auto HostProcess = Process ? UcPtr(Process) : nullptr;
    if (!HostProcess)
        return STATUS_INVALID_PARAMETER;
    return LookupProcessByProcessIdInternal(ProcessId, HostProcess);
}

HANDLE h_PsGetProcessId(_EPROCESS* Process) {
    if (!Process)
        return 0;
    auto HostProc = UcPtr(Process);
    return HostProc ? OsLayout::GetProcessId(HostProc) : nullptr;
}

_EPROCESS* h_PsGetCurrentProcess() {
    auto Thread = UnicornThread::GetCurrentEthread();
    auto Val = Thread ? (_EPROCESS*)Thread->Tcb.ApcState.Process : (_EPROCESS*)EPROCESS_BASE_UC;
    if (!Val) Val = (_EPROCESS*)EPROCESS_BASE_UC;
    Logger::Log("{GRY}\tReturning : %llx{RESET}\n", Val);
    return Val;
}

_EPROCESS* h_PsGetCurrentThreadProcess() {
    auto Thread = UnicornThread::GetCurrentEthread();
    auto Val = Thread ? (_EPROCESS*)Thread->Tcb.Process : (_EPROCESS*)EPROCESS_BASE_UC;
    return Val ? Val : (_EPROCESS*)EPROCESS_BASE_UC;
}

HANDLE h_PsGetCurrentThreadId() {
    auto Thread = UnicornThread::GetCurrentEthread();
    return Thread ? OsLayout::GetThreadCidThread(Thread) : (HANDLE)8;
}

HANDLE h_PsGetCurrentThreadProcessId() {
    auto Thread = UnicornThread::GetCurrentEthread();
    return Thread ? OsLayout::GetThreadCidProcess(Thread) : (HANDLE)4;
}

bool h_PsIsProtectedProcess(_EPROCESS* process) {
    if (!process) return false;
    auto HostProc = UcPtr(process);
    if (!HostProc) return false;
    if (OsLayout::GetProcessId(HostProc) == (PVOID)4) {
        return true;
    }
    return (OsLayout::GetProcessProtectionLevel(HostProc) & 7) != 0;
}

PACCESS_TOKEN h_PsReferencePrimaryToken(_EPROCESS* Process) {
    if (!Process)
        return nullptr;
    auto HostProc = UcPtr(Process);
    if (!HostProc)
        return nullptr;
    _EX_FAST_REF* a1 = OsLayout::GetProcessTokenRef(HostProc);
    auto Value = a1->Value;
    signed __int64 v3;
    signed __int64 v4; // rdi
    unsigned int v5; // r8d
    unsigned __int64 v6; // rdi

    if ((a1->Value & 0xF) != 0) {
        do {
            v3 = _InterlockedCompareExchange64((volatile long long*)a1, Value - 1, Value);
            if (Value == v3)
                break;
            Value = v3;
        } while ((v3 & 0xF) != 0);
    }
    v4 = Value;
    v5 = Value & 0xF;
    v6 = v4 & 0xFFFFFFFFFFFFFFF0ui64;
    uint64_t TokenUc = (v5 > 1 && v6 >= 0x10000ULL) ? v6 : (a1->Value & ~0xFULL);
    if (TokenUc < 0x10000ULL) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        uint64_t FakeTokenUc = UnicornMem::AllocateVariable(Uc, 64, "FakeToken");
        if (FakeTokenUc) {
            a1->Value = FakeTokenUc | 7ULL;
            TokenUc = FakeTokenUc;
        }
    }

    Logger::Log("{GRY}\tReturning Token : %llx{RESET}\n", (const void*)TokenUc);
    return (PACCESS_TOKEN)TokenUc;
}

NTSTATUS h_PsCreateSystemThread(PHANDLE ThreadHandle, ULONG DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, HANDLE ProcessHandle, void* ClientId,
    void* StartRoutine, PVOID StartContext) {
    (void)DesiredAccess; (void)ObjectAttributes;
    uint64_t TargetPid = 4ULL;
    if (ProcessHandle) {
        uint64_t ProcUc = ProcessVmManager::ResolveProcessHandleToUc(ProcessHandle);
        if (ProcUc) {
            if (const auto* HostP = (const _EPROCESS*)UnicornMem::UcToHost(ProcUc)) {
                HANDLE ProcPid = OsLayout::GetProcessId(HostP);
                if (ProcPid) TargetPid = (uint64_t)(uintptr_t)ProcPid;
            }
        }
    }
    ThreadContext* Ctx = nullptr;
    __try {
        Ctx = UnicornThread::Create((uint64_t)StartRoutine, (uint64_t)StartContext, ThreadHandle, TargetPid, true);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Logger::Log("{RED}PsCreateSystemThread: exception 0x%08x creating thread for routine 0x%llx{RESET}\n",
            GetExceptionCode(), (uint64_t)StartRoutine);
        return STATUS_NO_MEMORY;
    }
    if (!Ctx)
        return STATUS_NO_MEMORY;

    if (ClientId) {
        struct KevlarClientId { HANDLE UniqueProcess; HANDLE UniqueThread; };
        if (auto* HostCid = (KevlarClientId*)UcPtr((uint8_t*)ClientId)) {
            HostCid->UniqueProcess = (HANDLE)(uintptr_t)TargetPid;
            HostCid->UniqueThread = (HANDLE)(uintptr_t)Ctx->ThreadId;
        }
    }

    return STATUS_SUCCESS;
}

NTSTATUS h_PsTerminateSystemThread(NTSTATUS exitstatus) {
    auto* Ctx = UnicornThread::GetCurrent();
    Logger::Log("{MAG}\tPsTerminateSystemThread: tid=%llu status=0x%08x{RESET}\n",
        Ctx ? Ctx->ThreadId : 0ULL, (uint32_t)exitstatus);
    if (Ctx) {
        Ctx->ExitStatus = exitstatus;
        Ctx->Terminated.store(true, std::memory_order_release);
        if (Ctx->Engine) {
            uc_emu_stop(Ctx->Engine);
        }
    } else if (UnicornEmu::PrimaryEngine) {
        uc_emu_stop(UnicornEmu::PrimaryEngine);
    }
    return exitstatus;
}

static uc_engine* SyntheticListEngine = nullptr;
static uint64_t SyntheticProc1Uc = 0; // svchost.exe (native 64-bit, PID 0x400)
static uint64_t SyntheticProc2Uc = 0; // wow64host.exe (WoW64 32-bit, PID 0x800)

static void EnsureSyntheticProcessList() {
    auto Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc)
        return;

    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    if (SyntheticProc1Uc && SyntheticProc2Uc)
        return;

    SyntheticListEngine = Uc;
    auto InitSyntheticProc = [&](uint64_t Pid, const char* Name, bool IsWow64) -> uint64_t {
        uint64_t UcAddr = UnicornMem::AllocateVariable(Uc, sizeof(_EPROCESS), "SyntheticEPROCESS");
        if (!UcAddr)
            return 0;
        auto HostEproc = (_EPROCESS*)UnicornMem::UcToHost(UcAddr);
        memset(HostEproc, 0, sizeof(_EPROCESS));
        OsLayout::SetProcessId(HostEproc, Pid);
        HostEproc->Pcb.DirectoryTableBase = GuestPageTables::AllocateDirectoryTableBaseForPid(Pid);
        OsLayout::SetParentProcessId(HostEproc, 4);
        OsLayout::SetOwnerProcessId(HostEproc, Pid);
        OsLayout::SetProcessCreateTime(HostEproc, GetBootSystemTime100Ns() + 50000000LL);
        if (OsLayout::IsWin10EprocessLayout()) {
            HostEproc->AddressSpaceInitialized = 2;
            HostEproc->HasAddressSpace = 1;
            HostEproc->ProcessInserted = 1;
        }
        OsLayout::SetProcessActiveThreads(HostEproc, 1);
        OsLayout::SetProcessImageFileName(HostEproc, Name);

        uint64_t ProcWlhUc = UcAddr + offsetof(_EPROCESS, Pcb.Header.WaitListHead);
        HostEproc->Pcb.Header.WaitListHead.Flink = (PLIST_ENTRY)ProcWlhUc;
        HostEproc->Pcb.Header.WaitListHead.Blink = (PLIST_ENTRY)ProcWlhUc;
        uint64_t ThListUc = UcAddr + OsLayout::GetProcessThreadListHeadOffset();
        auto* ThList = OsLayout::GetProcessThreadListHead(HostEproc);
        ThList->Flink = (PLIST_ENTRY)ThListUc;
        ThList->Blink = (PLIST_ENTRY)ThListUc;

        auto AllocUserPage = [&](const char* TagName) -> uint64_t {
            void* Buf = _aligned_malloc(0x1000, 0x1000);
            if (!Buf)
                return 0;
            memset(Buf, 0, 0x1000);
            uint64_t UAddr = UnicornMem::AllocateUsermode(Uc, 0x1000, Buf);
            if (!UAddr) {
                _aligned_free(Buf);
                return 0;
            }
            (void)TagName;
            return UAddr;
        };

        uint64_t Peb64Uc = AllocUserPage("SyntheticPEB64");
        if (Peb64Uc) {
            auto HostPeb64 = (uint8_t*)UnicornMem::UcToHost(Peb64Uc);
            WriteLe<uint64_t>(HostPeb64 + 0x10, static_cast<uint64_t>(0x00007FF600000000ULL)); // ImageBaseAddress
            OsLayout::SetProcessPeb(HostEproc, Peb64Uc);
            OsLayout::SetProcessSectionBase(HostEproc, 0x00007FF600000000ULL);
        }

        if (IsWow64) {
            uint64_t Ew64Uc = UnicornMem::AllocateVariable(Uc, 0x40, "SyntheticEWOW64PROCESS");
            uint64_t Peb32Uc = AllocUserPage("SyntheticPEB32");
            if (Ew64Uc && Peb32Uc) {
                auto HostEw64 = (uint64_t*)UnicornMem::UcToHost(Ew64Uc);
                auto HostPeb32 = (uint8_t*)UnicornMem::UcToHost(Peb32Uc);
                memset(HostEw64, 0, 0x40);
                WriteLe<uint32_t>(HostPeb32 + 0x08, static_cast<uint32_t>(0x00400000U)); // PEB32 ImageBaseAddress
                HostEw64[0] = Peb32Uc;                        // _EWOW64PROCESS::Peb (< 0x7FFF0000)
                HostEw64[1] = 0x014CULL;                      // Machine = IMAGE_FILE_MACHINE_I386
                OsLayout::SetProcessWoW64(HostEproc, Ew64Uc);
            }
        }

        FakeProcessMap[Pid] = UcAddr;
        uint64_t InitTid = Pid + 4ULL;
        if (!FakeThreadMap.count(InitTid)) {
            uint64_t EthUc = UnicornMem::AllocateVariable(Uc, sizeof(_ETHREAD), "SyntheticProcThread");
            if (EthUc) {
                auto* HostEth = (_ETHREAD*)UnicornMem::UcToHost(EthUc);
                memset(HostEth, 0, sizeof(_ETHREAD));
                HostEth->Tcb.Header.Type = 6;
                HostEth->Tcb.MiscFlags |= 0x4000; // ApcQueueable
                OsLayout::SetThreadCid(HostEth, Pid, InitTid);
                HostEth->Tcb.Process = (_KPROCESS*)UcAddr;
                HostEth->Tcb.ApcState.Process = (_KPROCESS*)UcAddr;
                uint64_t Wlh = EthUc + offsetof(_ETHREAD, Tcb.Header.WaitListHead);
                HostEth->Tcb.Header.WaitListHead.Flink = (PLIST_ENTRY)Wlh;
                HostEth->Tcb.Header.WaitListHead.Blink = (PLIST_ENTRY)Wlh;
                uint64_t Apc0 = EthUc + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]);
                HostEth->Tcb.ApcState.ApcListHead[0].Flink = (PLIST_ENTRY)Apc0;
                HostEth->Tcb.ApcState.ApcListHead[0].Blink = (PLIST_ENTRY)Apc0;
                uint64_t Apc1 = EthUc + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]);
                HostEth->Tcb.ApcState.ApcListHead[1].Flink = (PLIST_ENTRY)Apc1;
                HostEth->Tcb.ApcState.ApcListHead[1].Blink = (PLIST_ENTRY)Apc1;
                if (uint64_t TebUc = PopulateSyntheticUserTebLocked(Uc, Pid, InitTid, Peb64Uc)) {
                    HostEth->Tcb.Teb = (PVOID)TebUc;
                }
                FakeThreadMap[InitTid] = EthUc;
            }
        }
        return UcAddr;
    };

    SyntheticProc1Uc = InitSyntheticProc(0x400ULL, "svchost.exe", false);
    SyntheticProc2Uc = InitSyntheticProc(0x800ULL, "wow64host.exe", true);

    if (SyntheticProc1Uc && SyntheticProc2Uc) {
        auto SysHost = (_EPROCESS*)UnicornMem::UcToHost(EPROCESS_BASE_UC);
        auto P1Host = (_EPROCESS*)UnicornMem::UcToHost(SyntheticProc1Uc);
        auto P2Host = (_EPROCESS*)UnicornMem::UcToHost(SyntheticProc2Uc);
        if (SysHost && P1Host && P2Host) {
            uint64_t LinkOff = OsLayout::GetProcessActiveLinksOffset();
            uint64_t SysLink = EPROCESS_BASE_UC + LinkOff;
            uint64_t P1Link = SyntheticProc1Uc + LinkOff;
            uint64_t P2Link = SyntheticProc2Uc + LinkOff;
            auto* SysL = OsLayout::GetProcessActiveLinks(SysHost);
            auto* P1L = OsLayout::GetProcessActiveLinks(P1Host);
            auto* P2L = OsLayout::GetProcessActiveLinks(P2Host);
            SysL->Flink = (PLIST_ENTRY)P1Link;
            SysL->Blink = (PLIST_ENTRY)P2Link;
            P1L->Flink = (PLIST_ENTRY)P2Link;
            P1L->Blink = (PLIST_ENTRY)SysLink;
            P2L->Flink = (PLIST_ENTRY)SysLink;
            P2L->Blink = (PLIST_ENTRY)P1Link;
        }
    }
}

static std::unordered_map<uint64_t, uint64_t> HandleToObjMap;
static uint64_t NextSyntheticHandle = 0x200ULL;

uint64_t LookupSyntheticProcessByHandle(HANDLE Handle) {
    uint64_t Raw = (uint64_t)(uintptr_t)Handle & ~0x8000000000000000ULL;
    if (Raw == 0x104ULL)
        return EPROCESS_BASE_UC;
    EnsureSyntheticProcessList();
    if (Raw == 0x108ULL)
        return SyntheticProc1Uc ? SyntheticProc1Uc : EPROCESS_BASE_UC;
    if (Raw == 0x10CULL)
        return SyntheticProc2Uc ? SyntheticProc2Uc : EPROCESS_BASE_UC;
    uint64_t Cand = 0;
    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        auto It = HandleToObjMap.find(Raw);
        if (It != HandleToObjMap.end())
            Cand = It->second;
    }
    return (Cand && IsSyntheticProcessAddress(Cand)) ? Cand : 0;
}

bool IsSyntheticThreadAddress(uint64_t Addr) {
    if (!Addr) return false;
    if (Addr == ETHREAD_BASE_UC) return true;
    {
        std::lock_guard<std::mutex> TLock(UnicornThread::ThreadLock);
        for (const auto& [Tid, Ctx] : UnicornThread::ThreadByIdMap) {
            (void)Tid;
            if (Ctx && Ctx->EthreadUcAddr == Addr) return true;
        }
    }
    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    for (const auto& [Tid, EthUc] : FakeThreadMap) {
        (void)Tid;
        if (EthUc != THREAD_MAP_MISS && EthUc == Addr) return true;
    }
    return false;
}

bool LookupSyntheticThreadByHandle(HANDLE Handle, uint64_t& OutEthreadUc, uint64_t& OutTid, ThreadContext** OutCtx) {
    OutEthreadUc = 0;
    OutTid = 0;
    if (OutCtx) *OutCtx = nullptr;
    if (!Handle) return false;
    uint64_t FullRaw = (uint64_t)(uintptr_t)Handle;
    if (FullRaw == ~1ULL || FullRaw == 0xFFFFFFFEULL) {
        if (auto* Cur = UnicornThread::GetCurrent()) {
            OutEthreadUc = Cur->EthreadUcAddr;
            OutTid = Cur->ThreadId;
            if (OutCtx) *OutCtx = Cur;
            return true;
        }
        OutEthreadUc = ETHREAD_BASE_UC;
        OutTid = 8ULL;
        return true;
    }
    uint64_t Raw = FullRaw & ~0x8000000000000000ULL;
    if (auto* Spawned = UnicornThread::FindByThreadId(Raw)) {
        OutEthreadUc = Spawned->EthreadUcAddr;
        OutTid = Spawned->ThreadId;
        if (OutCtx) *OutCtx = Spawned;
        return true;
    }
    if (Raw == 0x110ULL) {
        OutEthreadUc = ETHREAD_BASE_UC;
        OutTid = 8ULL;
        return true;
    }
    uint64_t MappedObj = 0;
    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        auto It = HandleToObjMap.find(Raw);
        if (It != HandleToObjMap.end()) MappedObj = It->second;
    }
    if (!MappedObj || !IsSyntheticThreadAddress(MappedObj))
        return false;
    OutEthreadUc = MappedObj;
    {
        std::lock_guard<std::mutex> TLock(UnicornThread::ThreadLock);
        for (const auto& [Tid, Ctx] : UnicornThread::ThreadByIdMap) {
            if (Ctx && Ctx->EthreadUcAddr == MappedObj) {
                OutTid = Tid;
                if (OutCtx) *OutCtx = Ctx;
                return true;
            }
        }
    }
    if (const auto* HostEth = (const _ETHREAD*)UnicornMem::UcToHost(MappedObj)) {
        HANDLE TidH = OsLayout::GetThreadCidThread(HostEth);
        if (TidH) OutTid = (uint64_t)(uintptr_t)TidH;
    }
    if (!OutTid) OutTid = 8ULL;
    return true;
}

void CollectSyntheticProcessSnapshots(std::vector<SyntheticProcessSnapshotEntry>& OutList) {
    OutList.clear();
    EnsureSyntheticProcessList();
    int64_t BootTime = GetBootSystemTime100Ns();

    // 0) System Idle Process (PID 0)
    {
        SyntheticProcessSnapshotEntry Idle;
        Idle.Pid = 0;
        Idle.ParentPid = 0;
        Idle.SessionId = 0;
        Idle.CreateTime100Ns = BootTime;
        uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
        for (uint32_t C = 0; C < CpuCnt; ++C) {
            Idle.ThreadIds.push_back((uint64_t)(C + 1));
        }
        OutList.push_back(std::move(Idle));
    }

    // 1) System (PID 4) + active worker threads
    {
        SyntheticProcessSnapshotEntry Sys;
        Sys.EprocessUc = EPROCESS_BASE_UC;
        Sys.Pid = 4;
        Sys.ParentPid = 0;
        Sys.SessionId = 0;
        Sys.CreateTime100Ns = BootTime;
        Sys.ImageName = L"System";
        Sys.ThreadIds.push_back(8);
        {
            std::lock_guard<std::mutex> TLock(UnicornThread::ThreadLock);
            for (const auto& [Tid, Ctx] : UnicornThread::ThreadByIdMap) {
                if (Ctx && Ctx->Running && !Ctx->Finished.load(std::memory_order_acquire) && Tid != 8) {
                    Sys.ThreadIds.push_back(Tid);
                }
            }
        }
        OutList.push_back(std::move(Sys));
    }

    auto AppendEproc = [&](uint64_t ProcUc, uint64_t DefaultPid, const wchar_t* DefaultName, uint64_t FirstTid) {
        SyntheticProcessSnapshotEntry E;
        E.EprocessUc = ProcUc;
        E.Pid = DefaultPid;
        E.ParentPid = 4;
        E.SessionId = 1;
        E.CreateTime100Ns = BootTime + 50000000LL;
        E.ImageName = DefaultName;
        if (ProcUc) {
            if (auto* HostP = (_EPROCESS*)UnicornMem::UcToHost(ProcUc)) {
                HANDLE PidH = OsLayout::GetProcessId(HostP);
                HANDLE PPidH = OsLayout::GetParentProcessId(HostP);
                int64_t Ct = OsLayout::GetProcessCreateTime(HostP);
                const char* Img = OsLayout::GetProcessImageFileName(HostP);
                if (PidH) E.Pid = (uint64_t)(uintptr_t)PidH;
                if (PPidH) E.ParentPid = (uint64_t)(uintptr_t)PPidH;
                if (Ct > 0) E.CreateTime100Ns = Ct;
                if (Img && Img[0] != '\0') {
                    E.ImageName.clear();
                    for (size_t I = 0; I < 15 && Img[I] != '\0'; ++I) {
                        E.ImageName.push_back((wchar_t)(unsigned char)Img[I]);
                    }
                }
            }
        }
        E.ThreadIds.push_back(FirstTid);
        OutList.push_back(std::move(E));
    };

    AppendEproc(SyntheticProc1Uc, 0x400ULL, L"svchost.exe", 0x404ULL);
    AppendEproc(SyntheticProc2Uc, 0x800ULL, L"wow64host.exe", 0x804ULL);

    if (!KevlarGlobal::HostProcName.empty() &&
        _stricmp(KevlarGlobal::HostProcName.c_str(), "System") != 0 &&
        _stricmp(KevlarGlobal::HostProcName.c_str(), "svchost.exe") != 0 &&
        _stricmp(KevlarGlobal::HostProcName.c_str(), "wow64host.exe") != 0) {
        SyntheticProcessSnapshotEntry Custom;
        Custom.Pid = 0x1338ULL;
        Custom.ParentPid = 0x400ULL;
        Custom.SessionId = 1;
        Custom.CreateTime100Ns = BootTime + 90000000LL;
        for (unsigned char Ch : KevlarGlobal::HostProcName) {
            if (Ch == '\0') break;
            Custom.ImageName.push_back((wchar_t)Ch);
        }
        Custom.ThreadIds.push_back(0x133CULL);
        OutList.push_back(std::move(Custom));
    }
}

HANDLE LookupSyntheticHandleByObject(PVOID Object, ULONG HandleAttributes) {
    uint64_t KernelFlag = (HandleAttributes & 0x200) ? 0x8000000000000000ULL : 0ULL;
    uint64_t Obj = (uint64_t)(uintptr_t)Object;
    if (!Obj || Obj == EPROCESS_BASE_UC)
        return (HANDLE)(KernelFlag | 0x104ULL);
    EnsureSyntheticProcessList();
    if (Obj == SyntheticProc1Uc)
        return (HANDLE)(KernelFlag | 0x108ULL);
    if (Obj == SyntheticProc2Uc)
        return (HANDLE)(KernelFlag | 0x10CULL);
    if (Obj == ETHREAD_BASE_UC)
        return (HANDLE)(KernelFlag | 0x110ULL);

    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    for (const auto& Kv : HandleToObjMap) {
        if (Kv.second == Obj)
            return (HANDLE)(KernelFlag | Kv.first);
    }
    uint64_t RawH = NextSyntheticHandle;
    NextSyntheticHandle += 4;
    HandleToObjMap[RawH] = Obj;
    return (HANDLE)(KernelFlag | RawH);
}

HANDLE AllocateUniqueSyntheticHandleForObject(PVOID Object, ULONG HandleAttributes) {
    uint64_t KernelFlag = (HandleAttributes & 0x200) ? 0x8000000000000000ULL : 0ULL;
    uint64_t Obj = (uint64_t)(uintptr_t)Object;
    if (!Obj) Obj = EPROCESS_BASE_UC;
    EnsureSyntheticProcessList();
    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    uint64_t RawH = NextSyntheticHandle;
    NextSyntheticHandle += 4;
    HandleToObjMap[RawH] = Obj;
    return (HANDLE)(KernelFlag | RawH);
}

bool IsSyntheticProcessAddress(uint64_t Addr) {
    if (!Addr)
        return false;
    if (Addr == EPROCESS_BASE_UC)
        return true;
    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    if (Addr == SyntheticProc1Uc || Addr == SyntheticProc2Uc)
        return true;
    for (const auto& Kv : FakeProcessMap) {
        if (Kv.second == Addr)
            return true;
    }
    return false;
}

void RegisterExternalSyntheticProcess(uint64_t Pid, uint64_t EprocessUc) {
    if (!Pid || !EprocessUc) return;
    EnsureSyntheticProcessList();
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    auto* HostEproc = (_EPROCESS*)UnicornMem::UcToHost(EprocessUc);
    if (HostEproc && !HostEproc->Pcb.DirectoryTableBase) {
        HostEproc->Pcb.DirectoryTableBase = GuestPageTables::AllocateDirectoryTableBaseForPid(Pid);
    }

    std::lock_guard<std::mutex> Lock(FakeProcessLock);
    FakeProcessMap[Pid] = EprocessUc;

    uint64_t InitTid = Pid + 4ULL;
    if (Uc && !FakeThreadMap.count(InitTid)) {
        uint64_t EthUc = UnicornMem::AllocateVariable(Uc, sizeof(_ETHREAD), "SyntheticProcThread");
        if (EthUc) {
            auto* HostEth = (_ETHREAD*)UnicornMem::UcToHost(EthUc);
            memset(HostEth, 0, sizeof(_ETHREAD));
            HostEth->Tcb.Header.Type = 6;
            OsLayout::SetThreadCid(HostEth, Pid, InitTid);
            HostEth->Tcb.Process = (_KPROCESS*)EprocessUc;
            HostEth->Tcb.ApcState.Process = (_KPROCESS*)EprocessUc;
            HostEth->Tcb.State = 1;
            HostEth->Tcb.MiscFlags |= 0x4000; // ApcQueueable
            uint64_t Wlh = EthUc + offsetof(_ETHREAD, Tcb.Header.WaitListHead);
            HostEth->Tcb.Header.WaitListHead.Flink = (PLIST_ENTRY)Wlh;
            HostEth->Tcb.Header.WaitListHead.Blink = (PLIST_ENTRY)Wlh;
            uint64_t Apc0 = EthUc + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[0]);
            HostEth->Tcb.ApcState.ApcListHead[0].Flink = (PLIST_ENTRY)Apc0;
            HostEth->Tcb.ApcState.ApcListHead[0].Blink = (PLIST_ENTRY)Apc0;
            uint64_t Apc1 = EthUc + offsetof(_ETHREAD, Tcb.ApcState.ApcListHead[1]);
            HostEth->Tcb.ApcState.ApcListHead[1].Flink = (PLIST_ENTRY)Apc1;
            HostEth->Tcb.ApcState.ApcListHead[1].Blink = (PLIST_ENTRY)Apc1;
            FakeThreadMap[InitTid] = EthUc;
        }
    }

    auto* SysHost = (_EPROCESS*)UnicornMem::UcToHost(EPROCESS_BASE_UC);
    auto* SysLinks = SysHost ? OsLayout::GetProcessActiveLinks(SysHost) : nullptr;
    auto* NewLinks = HostEproc ? OsLayout::GetProcessActiveLinks(HostEproc) : nullptr;
    if (NewLinks && SysLinks && SysLinks->Blink) {
        uint64_t LinkOff = OsLayout::GetProcessActiveLinksOffset();
        uint64_t SysLink = EPROCESS_BASE_UC + LinkOff;
        uint64_t NewLink = EprocessUc + LinkOff;
        if (NewLinks->Flink == nullptr) {
            uint64_t TailLink = (uint64_t)SysLinks->Blink;
            if (auto* TailEntry = (LIST_ENTRY*)UnicornMem::UcToHost(TailLink)) {
                NewLinks->Flink = (PLIST_ENTRY)SysLink;
                NewLinks->Blink = (PLIST_ENTRY)TailLink;
                TailEntry->Flink = (PLIST_ENTRY)NewLink;
                SysLinks->Blink = (PLIST_ENTRY)NewLink;
            }
        }
    }
}

NTSTATUS h_NtGetNextProcess(HANDLE ProcessHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Flags, PHANDLE NewProcessHandle) {
    (void)Flags;
    auto HostOut = UcPtr(NewProcessHandle);
    Logger::Log("{CYN}\tNtGetNextProcess: handle=%p access=0x%x attrs=0x%x flags=0x%x out=%p{RESET}\n",
        ProcessHandle, DesiredAccess, HandleAttributes, Flags, NewProcessHandle);
    if (!HostOut)
        return STATUS_INVALID_PARAMETER;

    EnsureSyntheticProcessList();
    std::vector<std::pair<uint64_t, uint64_t>> Ordered; // (Pid, EprocessUc)
    Ordered.emplace_back(4ULL, EPROCESS_BASE_UC);
    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        for (const auto& [Pid, ProcUc] : FakeProcessMap) {
            if (Pid != 4ULL && ProcUc && ProcUc != EPROCESS_BASE_UC) {
                Ordered.emplace_back(Pid, ProcUc);
            }
        }
    }
    std::sort(Ordered.begin() + 1, Ordered.end(),
        [](const auto& A, const auto& B) { return A.first < B.first; });

    size_t NextIdx = 0;
    if (ProcessHandle != nullptr) {
        uint64_t CurProcUc = LookupSyntheticProcessByHandle(ProcessHandle);
        if ((uint64_t)(uintptr_t)ProcessHandle == ~0ULL || (uint64_t)(uintptr_t)ProcessHandle == 0xFFFFFFFFULL) {
            CurProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
        }
        if (!CurProcUc) {
            *HostOut = nullptr;
            return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
        }
        bool Matched = false;
        for (size_t I = 0; I < Ordered.size(); ++I) {
            if (Ordered[I].second == CurProcUc) {
                NextIdx = I + 1;
                Matched = true;
                break;
            }
        }
        if (!Matched) {
            *HostOut = nullptr;
            return (NTSTATUS)0x8000001AL;
        }
    }

    if (NextIdx >= Ordered.size()) {
        *HostOut = nullptr;
        return (NTSTATUS)0x8000001AL; // STATUS_NO_MORE_ENTRIES
    }

    uint64_t NextProcUc = Ordered[NextIdx].second;
    ACCESS_MASK ReqAccess = DesiredAccess ? DesiredAccess : 0x001FFFFFu;
    uint64_t CallerSpace = ProcessVmManager::GetCurrentProcessSpaceUc();
    ACCESS_MASK Granted = ObCallbackManager::DispatchHandleCallbacks(
        1u /*OB_OPERATION_HANDLE_CREATE*/, (HandleAttributes & 0x200u) != 0,
        NextProcUc, (uint64_t)PsProcessType, ReqAccess, CallerSpace, CallerSpace, STATUS_SUCCESS);
    HANDLE OutH = AllocateUniqueSyntheticHandleForObject((PVOID)NextProcUc, HandleAttributes);
    ObCallbackManager::RecordHandleGrantedAccess(OutH, Granted, HandleAttributes);
    *HostOut = OutH;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtGetNextThread(HANDLE ProcessHandle, HANDLE ThreadHandle, ACCESS_MASK DesiredAccess, ULONG HandleAttributes, ULONG Flags, PHANDLE NewThreadHandle) {
    (void)Flags;
    auto HostOut = UcPtr(NewThreadHandle);
    Logger::Log("{CYN}\tNtGetNextThread: proc=%p thread=%p access=0x%x attrs=0x%x flags=0x%x out=%p{RESET}\n",
        ProcessHandle, ThreadHandle, DesiredAccess, HandleAttributes, Flags, NewThreadHandle);
    if (!HostOut)
        return STATUS_INVALID_PARAMETER;

    EnsureSyntheticProcessList();
    uint64_t TargetProcUc = 0;
    if (!ProcessHandle) {
        *HostOut = nullptr;
        return (NTSTATUS)0xC0000008L;
    }
    if ((uint64_t)(uintptr_t)ProcessHandle == ~0ULL || (uint64_t)(uintptr_t)ProcessHandle == 0xFFFFFFFFULL) {
        TargetProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    } else {
        TargetProcUc = LookupSyntheticProcessByHandle(ProcessHandle);
    }
    if (!TargetProcUc) {
        *HostOut = nullptr;
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    uint64_t TargetPid = 4ULL;
    if (TargetProcUc != EPROCESS_BASE_UC) {
        if (const auto* HostP = (const _EPROCESS*)UnicornMem::UcToHost(TargetProcUc)) {
            HANDLE PidH = OsLayout::GetProcessId(HostP);
            if (PidH) TargetPid = (uint64_t)(uintptr_t)PidH;
        }
    }

    std::vector<std::pair<uint64_t, uint64_t>> ProcThreads; // (Tid, EthreadUc)
    if (TargetProcUc == EPROCESS_BASE_UC) {
        ProcThreads.emplace_back(8ULL, ETHREAD_BASE_UC);
    }
    {
        std::lock_guard<std::mutex> TLock(UnicornThread::ThreadLock);
        for (const auto& [Tid, Ctx] : UnicornThread::ThreadByIdMap) {
            if (Ctx && Ctx->Running && !Ctx->Finished.load(std::memory_order_acquire) &&
                Ctx->EthreadUcAddr && Ctx->OwnerPid == TargetPid) {
                ProcThreads.emplace_back(Tid, Ctx->EthreadUcAddr);
            }
        }
    }
    {
        std::lock_guard<std::mutex> Lock(FakeProcessLock);
        for (const auto& [Tid, EthUc] : FakeThreadMap) {
            if (EthUc == 0 || EthUc == THREAD_MAP_MISS || EthUc == ETHREAD_BASE_UC) continue;
            if (const auto* HostEth = (const _ETHREAD*)UnicornMem::UcToHost(EthUc)) {
                if ((uint64_t)HostEth->Tcb.Process == TargetProcUc ||
                    (uint64_t)(uintptr_t)OsLayout::GetThreadCidProcess(HostEth) == TargetPid) {
                    bool Dup = false;
                    for (const auto& Existing : ProcThreads) {
                        if (Existing.second == EthUc) { Dup = true; break; }
                    }
                    if (!Dup) ProcThreads.emplace_back(Tid, EthUc);
                }
            }
        }
    }
    std::sort(ProcThreads.begin(), ProcThreads.end(),
        [](const auto& A, const auto& B) { return A.first < B.first; });

    size_t NextIdx = 0;
    if (ThreadHandle != nullptr) {
        uint64_t PrevEthUc = 0, PrevTid = 0;
        if (!LookupSyntheticThreadByHandle(ThreadHandle, PrevEthUc, PrevTid)) {
            *HostOut = nullptr;
            return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
        }
        NextIdx = ProcThreads.size();
        for (size_t I = 0; I < ProcThreads.size(); ++I) {
            if (ProcThreads[I].second == PrevEthUc || ProcThreads[I].first > PrevTid) {
                NextIdx = (ProcThreads[I].second == PrevEthUc) ? (I + 1) : I;
                break;
            }
        }
    }

    if (NextIdx >= ProcThreads.size()) {
        *HostOut = nullptr;
        return (NTSTATUS)0x8000001AL; // STATUS_NO_MORE_ENTRIES
    }

    uint64_t NextEthUc = ProcThreads[NextIdx].second;
    ACCESS_MASK ReqAccess = DesiredAccess ? DesiredAccess : 0x001FFFFFu;
    uint64_t CallerSpace = ProcessVmManager::GetCurrentProcessSpaceUc();
    ACCESS_MASK Granted = ObCallbackManager::DispatchHandleCallbacks(
        1u /*OB_OPERATION_HANDLE_CREATE*/, (HandleAttributes & 0x200u) != 0,
        NextEthUc, (uint64_t)PsThreadType, ReqAccess, CallerSpace, CallerSpace, STATUS_SUCCESS);
    HANDLE OutH = AllocateUniqueSyntheticHandleForObject((PVOID)NextEthUc, HandleAttributes);
    ObCallbackManager::RecordHandleGrantedAccess(OutH, Granted, HandleAttributes);
    *HostOut = OutH;
    return STATUS_SUCCESS;
}

BOOLEAN h_PsGetVersion(PULONG MajorVersion, PULONG MinorVersion, PULONG BuildNumber, PUNICODE_STRING CSDVersion) {
    const auto OsVer = KevlarTelemetry::GetEffectiveOsVersion();
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (MajorVersion) {
        ULONG Val = OsVer.Major;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)MajorVersion, &Val, sizeof(Val));
    }
    if (MinorVersion) {
        ULONG Val = OsVer.Minor;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)MinorVersion, &Val, sizeof(Val));
    }
    if (BuildNumber) {
        ULONG Val = OsVer.Build;
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)BuildNumber, &Val, sizeof(Val));
    }
    if (CSDVersion) {
        if (auto* HostCsd = UcPtr(CSDVersion)) {
            HostCsd->Length = 0;
        }
    }
    return FALSE; // free (non-checked) build
}
