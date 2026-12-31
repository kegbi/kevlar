#include "include/unaligned_io.h"
#include "api/ps/ps_notify.h"
#include "api/ps/ps_process.h"
#include "api/nt/nt_memory.h"
#include "api/ob/ob_object.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/loader/os_layout.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <atomic>
#include <cstring>
#include <mutex>
#include <ostream>
#include <vector>

namespace {

constexpr NTSTATUS kStatusProcedureNotFound = (NTSTATUS)0xC000007AL;
constexpr size_t kMaxNotifyRoutines = 64;

struct ProcessNotifyEntry {
    uint64_t RoutineUc = 0;
    bool IsEx = false;
};

struct ThreadNotifyEntry {
    uint64_t RoutineUc = 0;
    bool NonSystemOnly = false;
};

struct LoadImageNotifyEntry {
    uint64_t RoutineUc = 0;
    uint64_t Flags = 0;
};

std::mutex gPsNotifyMu;
std::vector<ProcessNotifyEntry> gProcessRoutines;
std::vector<ThreadNotifyEntry> gThreadRoutines;
std::vector<LoadImageNotifyEntry> gImageRoutines;

std::atomic<uint32_t> gProcCount{ 0 };
std::atomic<uint32_t> gThrCount{ 0 };
std::atomic<uint32_t> gImgCount{ 0 };

thread_local bool gInProcNotify = false;
thread_local bool gInThrNotify = false;
thread_local bool gInImgNotify = false;

NTSTATUS RegisterOrRemoveProcessRoutine(const char* ApiName, uint64_t RoutineUc, bool IsEx, bool Remove, const char* Detail = "") {
    const uint64_t CallerRva = KevlarCurrentCallerRva();
    Logger::Log("{GRN}\t%s fn=0x%llx isEx=%d remove=%d caller=drv+0x%llx{RESET}\n",
        ApiName, RoutineUc, (int)IsEx, (int)Remove, CallerRva);

    if (!RoutineUc)
        return STATUS_INVALID_PARAMETER;

    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    if (Remove) {
        for (auto It = gProcessRoutines.begin(); It != gProcessRoutines.end(); ++It) {
            if (It->RoutineUc == RoutineUc && It->IsEx == IsEx) {
                gProcessRoutines.erase(It);
                gProcCount.store((uint32_t)gProcessRoutines.size(), std::memory_order_release);
                return STATUS_SUCCESS;
            }
        }
        return STATUS_INVALID_PARAMETER;
    }

    for (const auto& Existing : gProcessRoutines) {
        if (Existing.RoutineUc == RoutineUc)
            return STATUS_INVALID_PARAMETER;
    }
    if (gProcessRoutines.size() >= kMaxNotifyRoutines)
        return STATUS_INVALID_PARAMETER;

    gProcessRoutines.push_back(ProcessNotifyEntry{ RoutineUc, IsEx });
    gProcCount.store((uint32_t)gProcessRoutines.size(), std::memory_order_release);
    KevlarTelemetry::RecordCallback(ApiName, RoutineUc, CallerRva, Detail);
    return STATUS_SUCCESS;
}

NTSTATUS RegisterThreadRoutine(const char* ApiName, uint64_t RoutineUc, bool NonSystemOnly) {
    const uint64_t CallerRva = KevlarCurrentCallerRva();
    Logger::Log("{GRN}\t%s fn=0x%llx nonSys=%d caller=drv+0x%llx{RESET}\n",
        ApiName, RoutineUc, (int)NonSystemOnly, CallerRva);

    if (!RoutineUc)
        return STATUS_INVALID_PARAMETER;

    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    for (const auto& Existing : gThreadRoutines) {
        if (Existing.RoutineUc == RoutineUc)
            return STATUS_SUCCESS;
    }
    if (gThreadRoutines.size() >= kMaxNotifyRoutines)
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES

    gThreadRoutines.push_back(ThreadNotifyEntry{ RoutineUc, NonSystemOnly });
    gThrCount.store((uint32_t)gThreadRoutines.size(), std::memory_order_release);
    KevlarTelemetry::RecordCallback(ApiName, RoutineUc, CallerRva, NonSystemOnly ? "non_system" : "");
    return STATUS_SUCCESS;
}

NTSTATUS RegisterImageRoutine(const char* ApiName, uint64_t RoutineUc, uint64_t Flags) {
    const uint64_t CallerRva = KevlarCurrentCallerRva();
    Logger::Log("{GRN}\t%s fn=0x%llx flags=0x%llx caller=drv+0x%llx{RESET}\n",
        ApiName, RoutineUc, Flags, CallerRva);

    if (!RoutineUc)
        return STATUS_INVALID_PARAMETER;

    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    for (const auto& Existing : gImageRoutines) {
        if (Existing.RoutineUc == RoutineUc)
            return STATUS_SUCCESS;
    }
    if (gImageRoutines.size() >= kMaxNotifyRoutines)
        return (NTSTATUS)0xC000009AL; // STATUS_INSUFFICIENT_RESOURCES

    gImageRoutines.push_back(LoadImageNotifyEntry{ RoutineUc, Flags });
    gImgCount.store((uint32_t)gImageRoutines.size(), std::memory_order_release);
    KevlarTelemetry::RecordCallback(ApiName, RoutineUc, CallerRva, "");
    return STATUS_SUCCESS;
}

uint64_t AllocateDefaultCreateNotifyInfo(uc_engine* Uc, uint64_t ParentPid, const std::wstring& ImgPath) {
    const std::wstring EffImg = ImgPath.empty()
        ? (KevlarGlobal::HostProcPathW.empty() ? L"\\??\\C:\\Program Files\\App\\client_app.exe" : KevlarGlobal::HostProcPathW)
        : ImgPath;
    const std::wstring DosImg = (EffImg.rfind(L"\\??\\", 0) == 0) ? EffImg.substr(4) : EffImg;
    const std::wstring CmdStr = L"\"" + DosImg + L"\"";

    const size_t ImgBytes = EffImg.size() * sizeof(wchar_t);
    const size_t CmdBytes = CmdStr.size() * sizeof(wchar_t);
    const size_t TotalBytes = 0x80u + ImgBytes + sizeof(wchar_t) + CmdBytes + sizeof(wchar_t) + 16u;

    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'iNsP');
    auto* Host = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !Host) {
        if (BufUc) UnicornMem::FreePool(Uc, BufUc);
        return 0;
    }
    memset(Host, 0, TotalBytes);

    const uint64_t ImgUsUc = BufUc + 0x50u;
    const uint64_t CmdUsUc = BufUc + 0x60u;
    const uint64_t ImgStrUc = BufUc + 0x80u;
    const uint64_t CmdStrUc = ((ImgStrUc + ImgBytes + sizeof(wchar_t) + 7ULL) & ~7ULL);

    auto* ImgUs = (UNICODE_STRING*)(Host + 0x50u);
    ImgUs->Length = (USHORT)ImgBytes;
    ImgUs->MaximumLength = (USHORT)(ImgBytes + sizeof(wchar_t));
    ImgUs->Buffer = (PWSTR)ImgStrUc;
    if (ImgBytes > 0) memcpy(Host + 0x80u, EffImg.data(), ImgBytes);

    auto* CmdUs = (UNICODE_STRING*)(Host + 0x60u);
    CmdUs->Length = (USHORT)CmdBytes;
    CmdUs->MaximumLength = (USHORT)(CmdBytes + sizeof(wchar_t));
    CmdUs->Buffer = (PWSTR)CmdStrUc;
    if (CmdBytes > 0) memcpy(Host + (CmdStrUc - BufUc), CmdStr.data(), CmdBytes);

    WriteLe<uint64_t>(Host + 0x00, static_cast<uint64_t>(0x48ULL));      // Size
    WriteLe<uint32_t>(Host + 0x08, static_cast<uint32_t>(1u));           // Flags (FileOpenNameAvailable)
    WriteLe<uint64_t>(Host + 0x10, static_cast<uint64_t>(ParentPid));    // ParentProcessId
    WriteLe<uint64_t>(Host + 0x18, static_cast<uint64_t>(ParentPid));    // CreatingThreadId.UniqueProcess
    WriteLe<uint64_t>(Host + 0x20, static_cast<uint64_t>(8ULL));         // CreatingThreadId.UniqueThread
    WriteLe<uint64_t>(Host + 0x30, static_cast<uint64_t>(ImgUsUc));      // ImageFileName
    WriteLe<uint64_t>(Host + 0x38, static_cast<uint64_t>(CmdUsUc));      // CommandLine
    WriteLe<int32_t>(Host + 0x40, static_cast<int32_t>(0));            // CreationStatus = STATUS_SUCCESS
    return BufUc;
}

} // namespace

namespace PsNotifyManager {

bool HasProcessNotifyRoutines() {
    return !gInProcNotify && gProcCount.load(std::memory_order_acquire) > 0;
}

bool HasThreadNotifyRoutines() {
    return !gInThrNotify && gThrCount.load(std::memory_order_acquire) > 0;
}

bool HasLoadImageNotifyRoutines() {
    return !gInImgNotify && gImgCount.load(std::memory_order_acquire) > 0;
}

NTSTATUS DispatchProcessNotify(
    uint64_t EprocessUc,
    uint64_t ParentPid,
    uint64_t Pid,
    bool Create,
    uint64_t CreateNotifyInfoUc,
    uint64_t SkipExplicitCallbackUc)
{
    if (gInProcNotify)
        return STATUS_SUCCESS;

    std::vector<ProcessNotifyEntry> Snap;
    {
        std::lock_guard<std::mutex> Guard(gPsNotifyMu);
        Snap = gProcessRoutines;
    }
    if (Snap.empty())
        return STATUS_SUCCESS;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return STATUS_SUCCESS;

    uint64_t TempNotifyInfoUc = 0;
    uint64_t EffInfoUc = Create ? CreateNotifyInfoUc : 0ULL;
    if (Create && !EffInfoUc) {
        for (const auto& Entry : Snap) {
            if (Entry.IsEx && Entry.RoutineUc != SkipExplicitCallbackUc) {
                TempNotifyInfoUc = AllocateDefaultCreateNotifyInfo(Uc, ParentPid, L"");
                EffInfoUc = TempNotifyInfoUc;
                break;
            }
        }
    }

    struct ScopedGuard {
        ScopedGuard() { gInProcNotify = true; }
        ~ScopedGuard() { gInProcNotify = false; }
    } ReentGuard;

    NTSTATUS FinalSt = STATUS_SUCCESS;
    std::vector<ProcessNotifyEntry> Notified;
    Notified.reserve(Snap.size());
    for (const auto& Entry : Snap) {
        if (!Entry.RoutineUc || Entry.RoutineUc == SkipExplicitCallbackUc)
            continue;
        if (Entry.IsEx) {
            UnicornEmu::InvokeGuestFunction(
                Entry.RoutineUc,
                EprocessUc,
                Pid,
                Create ? EffInfoUc : 0ULL,
                0,
                3,
                nullptr,
                0 /*PASSIVE_LEVEL*/);
            if (Create && EffInfoUc) {
                if (const auto* HostInfo = (const uint8_t*)UnicornMem::UcToHost(EffInfoUc)) {
                    NTSTATUS CreationSt = ReadLe<int32_t>(HostInfo + 0x40);
                    if (CreationSt < 0) {
                        Logger::Log("{YEL}\tPsCreateProcessNotifyRoutineEx(0x%llx) vetoed PID %llu with 0x%08x{RESET}\n",
                            Entry.RoutineUc, Pid, (uint32_t)CreationSt);
                        FinalSt = CreationSt;
                        break;
                    }
                }
            }
            if (Create) Notified.push_back(Entry);
        } else {
            UnicornEmu::InvokeGuestFunction(
                Entry.RoutineUc,
                ParentPid,
                Pid,
                Create ? 1ULL : 0ULL,
                0,
                3,
                nullptr,
                0 /*PASSIVE_LEVEL*/);
            if (Create) Notified.push_back(Entry);
        }
    }

    if (Create && FinalSt < 0 && !Notified.empty()) {
        for (auto It = Notified.rbegin(); It != Notified.rend(); ++It) {
            if (It->IsEx) {
                UnicornEmu::InvokeGuestFunction(
                    It->RoutineUc, EprocessUc, Pid, 0ULL, 0, 3, nullptr, 0 /*PASSIVE_LEVEL*/);
            } else {
                UnicornEmu::InvokeGuestFunction(
                    It->RoutineUc, ParentPid, Pid, 0ULL, 0, 3, nullptr, 0 /*PASSIVE_LEVEL*/);
            }
        }
    }

    if (TempNotifyInfoUc) {
        UnicornMem::FreePool(Uc, TempNotifyInfoUc);
    }
    return FinalSt;
}

void DispatchThreadNotify(uint64_t ProcessId, uint64_t ThreadId, bool Create, bool IsSystemThread) {
    if (!HasThreadNotifyRoutines())
        return;

    std::vector<ThreadNotifyEntry> Snap;
    {
        std::lock_guard<std::mutex> Guard(gPsNotifyMu);
        Snap = gThreadRoutines;
    }
    if (Snap.empty())
        return;

    struct ScopedGuard {
        ScopedGuard() { gInThrNotify = true; }
        ~ScopedGuard() { gInThrNotify = false; }
    } ReentGuard;

    for (const auto& Entry : Snap) {
        if (!Entry.RoutineUc)
            continue;
        if (Entry.NonSystemOnly && IsSystemThread)
            continue;
        UnicornEmu::InvokeGuestFunction(
            Entry.RoutineUc,
            ProcessId,
            ThreadId,
            Create ? 1ULL : 0ULL,
            0,
            3,
            nullptr,
            0 /*PASSIVE_LEVEL*/);
    }
}

void DispatchLoadImageNotify(
    const std::wstring& FullImageName,
    uint64_t ProcessId,
    uint64_t ImageBase,
    uint64_t ImageSize,
    bool SystemModeImage)
{
    if (!HasLoadImageNotifyRoutines())
        return;

    std::vector<LoadImageNotifyEntry> Snap;
    {
        std::lock_guard<std::mutex> Guard(gPsNotifyMu);
        Snap = gImageRoutines;
    }
    if (Snap.empty())
        return;

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return;

    const size_t StrBytes = FullImageName.size() * sizeof(wchar_t);
    const size_t TotalBytes = 0x60u + StrBytes + sizeof(wchar_t);
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'mIsP');
    auto* Host = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !Host) {
        if (BufUc) UnicornMem::FreePool(Uc, BufUc);
        return;
    }
    memset(Host, 0, TotalBytes);

    // [0x00..0x3F] IMAGE_INFO_EX, [0x40..0x4F] UNICODE_STRING, [0x50..] wide buffer
    const uint64_t ImgInfoUc = BufUc;
    const uint64_t NameUsUc = BufUc + 0x40u;
    const uint64_t NameBufUc = BufUc + 0x50u;

    uint32_t Props = SystemModeImage ? 0x100u /*ImageModeSystem*/ : 0u;
    WriteLe<uint32_t>(Host + 0x00, static_cast<uint32_t>(Props));
    WriteLe<uint64_t>(Host + 0x08, static_cast<uint64_t>(ImageBase));
    WriteLe<uint32_t>(Host + 0x10, static_cast<uint32_t>(0u));
    WriteLe<uint64_t>(Host + 0x18, static_cast<uint64_t>(ImageSize));
    WriteLe<uint32_t>(Host + 0x20, static_cast<uint32_t>(0u));

    auto* Us = (UNICODE_STRING*)(Host + 0x40u);
    Us->Length = (USHORT)StrBytes;
    Us->MaximumLength = (USHORT)(StrBytes + sizeof(wchar_t));
    Us->Buffer = (PWSTR)NameBufUc;
    if (StrBytes > 0) {
        memcpy(Host + 0x50u, FullImageName.data(), StrBytes);
    }

    struct ScopedGuard {
        ScopedGuard() { gInImgNotify = true; }
        ~ScopedGuard() { gInImgNotify = false; }
    } ReentGuard;

    for (const auto& Entry : Snap) {
        if (!Entry.RoutineUc)
            continue;
        UnicornEmu::InvokeGuestFunction(
            Entry.RoutineUc,
            NameUsUc,
            SystemModeImage ? 0ULL : ProcessId,
            ImgInfoUc,
            0,
            3,
            nullptr,
            0 /*PASSIVE_LEVEL*/);
    }

    UnicornMem::FreePool(Uc, BufUc);
}

void ExportSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    char Buf[128] = {};
    for (const auto& E : gProcessRoutines) {
        sprintf_s(Buf, "proc\t0x%llx\t0x%x\n", (unsigned long long)E.RoutineUc, E.IsEx ? 1u : 0u);
        Out << Buf;
    }
    for (const auto& E : gThreadRoutines) {
        sprintf_s(Buf, "thread\t0x%llx\t0x%x\n", (unsigned long long)E.RoutineUc, E.NonSystemOnly ? 1u : 0u);
        Out << Buf;
    }
    for (const auto& E : gImageRoutines) {
        sprintf_s(Buf, "image\t0x%llx\t0x%llx\n", (unsigned long long)E.RoutineUc, (unsigned long long)E.Flags);
        Out << Buf;
    }
}

void ImportSnapshotRow(const std::string& Kind, uint64_t RoutineUc, uint64_t Meta) {
    if (!RoutineUc) return;
    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    if (Kind == "proc" && gProcessRoutines.size() < kMaxNotifyRoutines) {
        gProcessRoutines.push_back(ProcessNotifyEntry{ RoutineUc, Meta != 0 });
        gProcCount.store((uint32_t)gProcessRoutines.size(), std::memory_order_release);
    } else if (Kind == "thread" && gThreadRoutines.size() < kMaxNotifyRoutines) {
        gThreadRoutines.push_back(ThreadNotifyEntry{ RoutineUc, Meta != 0 });
        gThrCount.store((uint32_t)gThreadRoutines.size(), std::memory_order_release);
    } else if (Kind == "image" && gImageRoutines.size() < kMaxNotifyRoutines) {
        gImageRoutines.push_back(LoadImageNotifyEntry{ RoutineUc, Meta });
        gImgCount.store((uint32_t)gImageRoutines.size(), std::memory_order_release);
    }
}

void ResetAll() {
    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    gProcessRoutines.clear();
    gThreadRoutines.clear();
    gImageRoutines.clear();
    gProcCount.store(0, std::memory_order_release);
    gThrCount.store(0, std::memory_order_release);
    gImgCount.store(0, std::memory_order_release);
}

} // namespace PsNotifyManager

NTSTATUS h_PsSetCreateProcessNotifyRoutine(PVOID NotifyRoutine, BOOLEAN Remove) {
    return RegisterOrRemoveProcessRoutine("PsSetCreateProcessNotifyRoutine", (uint64_t)NotifyRoutine, false, Remove != FALSE);
}

NTSTATUS h_PsSetCreateProcessNotifyRoutineEx(void* NotifyRoutine, BOOLEAN Remove) {
    return RegisterOrRemoveProcessRoutine("PsSetCreateProcessNotifyRoutineEx", (uint64_t)NotifyRoutine, true, Remove != FALSE);
}

NTSTATUS h_PsSetCreateProcessNotifyRoutineEx2(uint32_t NotifyType, PVOID NotifyInformation, BOOLEAN Remove) {
    if (NotifyType != 0u) // PsCreateProcessNotifySubsystems == 0
        return STATUS_INVALID_PARAMETER;
    char Detail[64] = {};
    sprintf_s(Detail, "notify_type=%u", NotifyType);
    return RegisterOrRemoveProcessRoutine("PsSetCreateProcessNotifyRoutineEx2", (uint64_t)NotifyInformation, true, Remove != FALSE, Detail);
}

NTSTATUS h_PspSetCreateProcessNotifyRoutine(PVOID NotifyRoutine, uint32_t Flags) {
    const bool Remove = (Flags & 1u) != 0;
    const bool IsEx = (Flags & 2u) != 0;
    return RegisterOrRemoveProcessRoutine("PspSetCreateProcessNotifyRoutine", (uint64_t)NotifyRoutine, IsEx, Remove);
}

NTSTATUS h_PsSetCreateThreadNotifyRoutine(PVOID NotifyRoutine) {
    return RegisterThreadRoutine("PsSetCreateThreadNotifyRoutine", (uint64_t)NotifyRoutine, false);
}

NTSTATUS h_PsSetCreateThreadNotifyRoutineEx(uint32_t NotifyType, PVOID NotifyInformation) {
    if (NotifyType > 1u)
        return STATUS_INVALID_PARAMETER;
    return RegisterThreadRoutine("PsSetCreateThreadNotifyRoutineEx", (uint64_t)NotifyInformation, NotifyType == 0u);
}

NTSTATUS h_PspSetCreateThreadNotifyRoutine(PVOID NotifyRoutine, uint32_t Flags) {
    return RegisterThreadRoutine("PspSetCreateThreadNotifyRoutine", (uint64_t)NotifyRoutine, (Flags & 1u) != 0);
}

NTSTATUS h_PsRemoveCreateThreadNotifyRoutine(PVOID NotifyRoutine) {
    const uint64_t TargetUc = (uint64_t)NotifyRoutine;
    if (!TargetUc)
        return kStatusProcedureNotFound;
    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    for (auto It = gThreadRoutines.begin(); It != gThreadRoutines.end(); ++It) {
        if (It->RoutineUc == TargetUc) {
            gThreadRoutines.erase(It);
            gThrCount.store((uint32_t)gThreadRoutines.size(), std::memory_order_release);
            Logger::Log("{CYN}\tPsRemoveCreateThreadNotifyRoutine: removed 0x%llx{RESET}\n", TargetUc);
            return STATUS_SUCCESS;
        }
    }
    return kStatusProcedureNotFound;
}

NTSTATUS h_PsSetLoadImageNotifyRoutine(PVOID NotifyRoutine) {
    return RegisterImageRoutine("PsSetLoadImageNotifyRoutine", (uint64_t)NotifyRoutine, 0);
}

NTSTATUS h_PsSetLoadImageNotifyRoutineEx(PVOID NotifyRoutine, uint64_t Flags) {
    return RegisterImageRoutine("PsSetLoadImageNotifyRoutineEx", (uint64_t)NotifyRoutine, Flags);
}

NTSTATUS h_PsRemoveLoadImageNotifyRoutine(void* NotifyRoutine) {
    const uint64_t TargetUc = (uint64_t)NotifyRoutine;
    if (!TargetUc)
        return kStatusProcedureNotFound;
    std::lock_guard<std::mutex> Guard(gPsNotifyMu);
    for (auto It = gImageRoutines.begin(); It != gImageRoutines.end(); ++It) {
        if (It->RoutineUc == TargetUc) {
            gImageRoutines.erase(It);
            gImgCount.store((uint32_t)gImageRoutines.size(), std::memory_order_release);
            Logger::Log("{CYN}\tPsRemoveLoadImageNotifyRoutine: removed 0x%llx{RESET}\n", TargetUc);
            return STATUS_SUCCESS;
        }
    }
    return kStatusProcedureNotFound;
}

HANDLE h_PsGetThreadProcessId(_ETHREAD* Thread) {
    if (Thread) {
        auto HostThread = UcPtr(Thread);
        return HostThread ? OsLayout::GetThreadCidProcess(HostThread) : nullptr;
    }
    return 0;
}

HANDLE h_PsGetThreadProcess(_ETHREAD* Thread) {
    if (Thread) {
        auto HostThread = UcPtr(Thread);
        return HostThread ? (HANDLE)HostThread->Tcb.Process : nullptr;
    }
    return 0;
}

char* h_PsGetProcessImageFileName(_EPROCESS* Process) {
    auto HostProc = Process ? UcPtr(Process) : nullptr;
    if (HostProc) {
        char* Img = OsLayout::GetProcessImageFileName(HostProc);
        if (Img[0] == '\0') {
            if (OsLayout::GetProcessId(HostProc) == (HANDLE)4) OsLayout::SetProcessImageFileName(HostProc, "System");
            else OsLayout::SetProcessImageFileName(HostProc, "svchost.exe");
        }
        return (char*)((uint64_t)Process + OsLayout::GetProcessImageFileNameOffset());
    }
    static uint64_t FallbackImageUc = 0;
    if (!FallbackImageUc) {
        uc_engine* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        FallbackImageUc = UnicornMem::AllocateVariable(Uc, 16, "FallbackImageName");
        if (FallbackImageUc) {
            if (void* HostFallback = UnicornMem::UcToHost(FallbackImageUc))
                memcpy(HostFallback, "System", 7);
        }
    }
    return (char*)FallbackImageUc;
}

BOOLEAN h_PsIsSystemThread(_ETHREAD* Thread) {
    auto HostThread = UcPtr(Thread);
    return HostThread && ((HostThread->Tcb.MiscFlags & 0x400) != 0);
}

static BOOLEAN ExfAcquireRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 cur = *Count;
    if (cur & 1) return FALSE;
    while (true) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur + 2, cur);
        if (prev == cur) return TRUE;
        cur = prev;
        if (cur & 1) return FALSE;
    }
}

static BOOLEAN ExAcquireRundownProtectionImpl(volatile LONG64* Count) {
    _mm_prefetch((const char*)Count, _MM_HINT_T0);
    LONG64 expected = *Count & ~1LL;
    if (_InterlockedCompareExchange64(Count, expected + 2, expected) == expected) return TRUE;
    return ExfAcquireRundownProtectionImpl(Count);
}

static void ExReleaseRundownProtectionImpl(volatile LONG64* Count) {
    LONG64 cur = *Count;
    while (true) {
        LONG64 prev = _InterlockedCompareExchange64(Count, cur - 2, cur);
        if (prev == cur) break;
        cur = prev;
    }
}

NTSTATUS h_PsAcquireProcessExitSynchronization(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    if (!HostProc) return STATUS_PROCESS_IS_TERMINATING;
    auto RunRef = reinterpret_cast<volatile LONG64*>(reinterpret_cast<uint8_t*>(HostProc) + 0x458);
    return ExAcquireRundownProtectionImpl(RunRef) ? STATUS_SUCCESS : STATUS_PROCESS_IS_TERMINATING;
}

void h_PsReleaseProcessExitSynchronization(_EPROCESS* Process) {
    auto HostProc = UcPtr(Process);
    if (!HostProc) return;
    auto RunRef = reinterpret_cast<volatile LONG64*>(reinterpret_cast<uint8_t*>(HostProc) + 0x458);
    ExReleaseRundownProtectionImpl(RunRef);
}

NTSTATUS h_PsSuspendProcess(void* Process) {
    Logger::Log("{MAG}\tPsSuspendProcess: process=%p{RESET}\n", Process);
    return 0;
}

NTSTATUS h_PsResumeProcess(void* Process) {
    Logger::Log("{MAG}\tPsResumeProcess: process=%p{RESET}\n", Process);
    return 0;
}

void* h_PsGetProcessSectionBaseAddress(void* Process) {
    Logger::Log("{CYN}\tPsGetProcessSectionBaseAddress: process=%p{RESET}\n", Process);
    if (!Process) return nullptr;
    if ((uint64_t)Process == EPROCESS_BASE_UC) {
        for (const auto& Mod : UnicornEmu::MappedSysMods) {
            std::string Low = Mod.Name;
            for (char& C : Low) C = (char)tolower((unsigned char)C);
            if (Low.find("ntoskrnl") != std::string::npos) return (void*)Mod.UcBase;
        }
        return (void*)SYSMOD_BASE_UC;
    }
    if (auto* HostProc = UcPtr((_EPROCESS*)Process)) {
        PVOID SecBase = OsLayout::GetProcessSectionBase(HostProc);
        if (SecBase) return SecBase;
        if (auto* Peb = OsLayout::GetProcessPeb(HostProc)) {
            if (auto* HostPeb = (uint8_t*)UnicornMem::UcToHost((uint64_t)Peb))
                return *(void**)(HostPeb + 0x10);
        }
    }
    return (void*)0x00007FF600000000ULL;
}

void h_PsDereferencePrimaryToken(PACCESS_TOKEN PrimaryToken) { (void)PrimaryToken; }
void h_PsDereferenceImpersonationToken(PACCESS_TOKEN ImpersonationToken) { (void)ImpersonationToken; }
void h_PsRevertToSelf() {}

NTSTATUS h_PsGetProcessExitStatus(void* Process) {
    Logger::Log("{CYN}\tPsGetProcessExitStatus: process=%p{RESET}\n", Process);
    return 0x103;
}

void* h_PsGetProcessWin32Process(void* Process) {
    Logger::Log("{CYN}\tPsGetProcessWin32Process: process=%p{RESET}\n", Process);
    return nullptr;
}

PVOID h_PsGetProcessDebugPort(PVOID Process) {
    Logger::Log("{CYN}\tPsGetProcessDebugPort: proc=%p -> 0x%llx{RESET}\n", Process, KevlarGlobal::SyntheticDebugPort);
    return (PVOID)KevlarGlobal::SyntheticDebugPort;
}

BOOLEAN h_PsGetProcessExitProcessCalled(PVOID Process) {
    (void)Process;
    return FALSE;
}

NTSTATUS h_ZwOpenProcess(PHANDLE ProcessHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID ClientId) {
    auto* HostOut = ProcessHandle ? UcPtr(ProcessHandle) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    ULONG Attrs = 0x200;
    if (ObjectAttributes) {
        if (auto* HostOa = UcPtr(ObjectAttributes)) Attrs = HostOa->Attributes;
    }
    HANDLE TargetPid = (HANDLE)4;
    if (ClientId) {
        if (auto* HostCid = (const uint64_t*)UnicornMem::UcToHost((uint64_t)ClientId)) {
            if (HostCid[0]) TargetPid = (HANDLE)HostCid[0];
        }
    }
    _EPROCESS* EprocUc = nullptr;
    NTSTATUS St = LookupProcessByProcessIdInternal(TargetPid, &EprocUc);
    if (St < 0 || !EprocUc) {
        *HostOut = nullptr;
        return (NTSTATUS)0xC000000B;
    }
    ACCESS_MASK ReqAccess = DesiredAccess ? DesiredAccess : 0x001FFFFFu;
    ACCESS_MASK Granted = ObCallbackManager::DispatchHandleCallbacks(
        1u, (Attrs & 0x200u) != 0, (uint64_t)EprocUc, (uint64_t)PsProcessType, ReqAccess,
        ProcessVmManager::GetCurrentProcessSpaceUc(), ProcessVmManager::GetCurrentProcessSpaceUc(), STATUS_SUCCESS);
    HANDLE OutH = AllocateUniqueSyntheticHandleForObject((PVOID)EprocUc, Attrs);
    ObCallbackManager::RecordHandleGrantedAccess(OutH, Granted, Attrs);
    *HostOut = OutH;
    return STATUS_SUCCESS;
}

NTSTATUS h_ZwOpenThread(PHANDLE ThreadHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID ClientId) {
    auto* HostOut = ThreadHandle ? UcPtr(ThreadHandle) : nullptr;
    if (!HostOut) return STATUS_INVALID_PARAMETER;
    ULONG Attrs = 0x200;
    if (ObjectAttributes) {
        if (auto* HostOa = UcPtr(ObjectAttributes)) Attrs = HostOa->Attributes;
    }
    HANDLE TargetTid = (HANDLE)8;
    if (ClientId) {
        if (auto* HostCid = (const uint64_t*)UnicornMem::UcToHost((uint64_t)ClientId)) {
            if (HostCid[1]) TargetTid = (HANDLE)HostCid[1];
        }
    }
    PVOID EthUc = nullptr;
    NTSTATUS St = LookupThreadByThreadIdInternal(TargetTid, &EthUc);
    if (St < 0 || !EthUc) {
        *HostOut = nullptr;
        return (NTSTATUS)0xC000000B;
    }
    ACCESS_MASK ReqAccess = DesiredAccess ? DesiredAccess : 0x001FFFFFu;
    ACCESS_MASK Granted = ObCallbackManager::DispatchHandleCallbacks(
        1u, (Attrs & 0x200u) != 0, (uint64_t)EthUc, (uint64_t)PsThreadType, ReqAccess,
        ProcessVmManager::GetCurrentProcessSpaceUc(), ProcessVmManager::GetCurrentProcessSpaceUc(), STATUS_SUCCESS);
    HANDLE OutH = AllocateUniqueSyntheticHandleForObject(EthUc, Attrs);
    ObCallbackManager::RecordHandleGrantedAccess(OutH, Granted, Attrs);
    *HostOut = OutH;
    return STATUS_SUCCESS;
}

ULONG h_PsGetThreadFreezeCount(PVOID Thread) {
    (void)Thread;
    return 0;
}
