#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "api/nt/nt_memory.h"
#include "api/ob/ob_object.h"
#include "api/ps/ps_process.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/unicorn_engine.h"
#include "core/loader/os_layout.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>
#include <cstring>
#include <string>

namespace KevlarSnapshot::detail {
namespace {

uint64_t FindOrCreateReplayProcess(
    uc_engine* Uc,
    uint64_t Pid,
    uint64_t ParentPid,
    const std::string& ImageName,
    uint64_t SectionBase = 0,
    bool HasProtection = false,
    uint8_t Protection = 0)
{
    if (Pid == 0 || Pid == 4ULL) return EPROCESS_BASE_UC;
    _EPROCESS* LookedUp = nullptr;
    LookupProcessByProcessIdInternal((HANDLE)(uintptr_t)Pid, &LookedUp);
    if (LookedUp) {
        if (auto* HostProc = (_EPROCESS*)UnicornMem::UcToHost((uint64_t)LookedUp)) {
            if (!ImageName.empty()) {
                OsLayout::SetProcessImageFileName(HostProc, ImageName.c_str());
            }
            if (SectionBase != 0) {
                OsLayout::SetProcessSectionBase(HostProc, SectionBase);
            }
            if (HasProtection) {
                OsLayout::SetProcessProtectionLevel(HostProc, Protection);
            }
        }
        return (uint64_t)LookedUp;
    }

    uint64_t ProcUc = UnicornMem::AllocateVariable(Uc, sizeof(_EPROCESS), "ReplayEPROCESS");
    auto* HostProc = ProcUc ? (_EPROCESS*)UnicornMem::UcToHost(ProcUc) : nullptr;
    if (!ProcUc || !HostProc) return 0;

    memset(HostProc, 0, sizeof(_EPROCESS));
    OsLayout::SetProcessId(HostProc, Pid);
    OsLayout::SetParentProcessId(HostProc, ParentPid ? ParentPid : 4ULL);
    OsLayout::SetProcessCreateTime(HostProc, GetVirtualSystemTime100Ns());
    HostProc->Pcb.DirectoryTableBase = GuestPageTables::AllocateDirectoryTableBaseForPid(Pid);
    uint64_t WlhUc = ProcUc + offsetof(_EPROCESS, Pcb.Header.WaitListHead);
    HostProc->Pcb.Header.WaitListHead.Flink = (PLIST_ENTRY)WlhUc;
    HostProc->Pcb.Header.WaitListHead.Blink = (PLIST_ENTRY)WlhUc;

    if (auto* SysHost = (_EPROCESS*)UnicornMem::UcToHost(EPROCESS_BASE_UC)) {
        if (const auto* SysTok = OsLayout::GetProcessTokenRef(SysHost)) {
            if (auto* NewTok = OsLayout::GetProcessTokenRef(HostProc)) {
                NewTok->Value = SysTok->Value;
            }
        }
    }
    if (auto* Tlh = OsLayout::GetProcessThreadListHead(HostProc)) {
        uint64_t TlhUc = ProcUc + OsLayout::GetProcessThreadListHeadOffset();
        Tlh->Flink = (PLIST_ENTRY)TlhUc;
        Tlh->Blink = (PLIST_ENTRY)TlhUc;
    }
    OsLayout::SetProcessActiveThreads(HostProc, 1u);
    OsLayout::SetProcessSectionBase(HostProc, SectionBase ? SectionBase : 0x00007FF600000000ULL);
    if (HasProtection) {
        OsLayout::SetProcessProtectionLevel(HostProc, Protection);
    }

    std::string Name = !ImageName.empty()
        ? ImageName
        : (KevlarGlobal::HostProcName.empty() ? "client_app.exe" : KevlarGlobal::HostProcName);
    OsLayout::SetProcessImageFileName(HostProc, Name.c_str());
    RegisterExternalSyntheticProcess(Pid, ProcUc);
    return ProcUc;
}

uint64_t GetCurrentBaseCallerPid() {
    if (const auto* BaseThr = (const _ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC)) {
        uint64_t Pid = (uint64_t)(uintptr_t)OsLayout::GetThreadCidProcess(BaseThr);
        if (Pid != 0) return Pid;
    }
    return 4ULL;
}

} // namespace

bool TryHandleObReplayOp(uc_engine* Uc, const std::string& Op, const MiniJson::Value& OpObj, const LARGE_INTEGER& Freq) {
    if (Op != "set_caller_process" && Op != "fire_ob_callback" && Op != "fire_ob_pre_op") {
        return false;
    }

    LARGE_INTEGER T0, T1;
    QueryPerformanceCounter(&T0);
    KevlarTelemetry::IoctlReplayRecord Rec;
    Rec.Op = Op;

    if (Op == "set_caller_process") {
        uint64_t Pid = OpObj.GetU64Or("pid", 4ULL);
        uint64_t ParentPid = OpObj.GetU64Or("parent_pid", 4ULL);
        std::string ImgName = OpObj.GetString("image_name");
        uint64_t SectionBase = 0;
        OpObj.TryGetU64Field("section_base", SectionBase);
        uint64_t ProtVal = 0;
        const bool HasProt = OpObj.TryGetU64Field("protection", ProtVal);
        uint64_t PrevMode = 0;
        const bool HasPrevMode = OpObj.TryGetU64Field("previous_mode", PrevMode);
        uint64_t ProcUc = FindOrCreateReplayProcess(
            Uc, Pid, ParentPid, ImgName, SectionBase, HasProt, (uint8_t)(ProtVal & 0xFFu));
        if (!ProcUc) {
            Rec.Status = (uint32_t)STATUS_INSUFFICIENT_RESOURCES;
        } else {
            if (auto* HostEth = (_ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC)) {
                HostEth->Tcb.Process = (_KPROCESS*)ProcUc;
                HostEth->Tcb.ApcState.Process = (_KPROCESS*)ProcUc;
                OsLayout::SetThreadCid(HostEth, Pid ? Pid : 4ULL, 8ULL);
                if (HasPrevMode) {
                    HostEth->Tcb.PreviousMode = (CHAR)(PrevMode & 1u);
                }
                if ((Pid != 0 && Pid != 4ULL) || (HasPrevMode && (PrevMode & 1u) != 0)) {
                    uint64_t PebUc = 0;
                    if (const auto* HostProc = (const _EPROCESS*)UnicornMem::UcToHost(ProcUc)) {
                        PebUc = (uint64_t)OsLayout::GetProcessPeb(HostProc);
                    }
                    HostEth->Tcb.Teb = (PVOID)EnsureSyntheticUserTeb(Uc, Pid, 8ULL, PebUc);
                }
            }
            Rec.Status = 0;
            Rec.Information = Pid;
            Logger::Log("{GRN}[REPLAY] set_caller_process: pid=%llu proc=0x%llx img=%s{RESET}\n",
                (unsigned long long)Pid, (unsigned long long)ProcUc, ImgName.empty() ? "-" : ImgName.c_str());
        }
        QueryPerformanceCounter(&T1);
        Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
        KevlarTelemetry::RecordIoctlReplay(Rec);
        return true;
    }

    // fire_ob_callback
    std::string ObjTypeStr = OpObj.GetString("object_type");
    if (ObjTypeStr.empty()) ObjTypeStr = "process";
    const bool IsThread = (ObjTypeStr == "thread");
    const uint32_t Operation = (uint32_t)OpObj.GetU64Or("operation", 1ULL);
    const ACCESS_MASK DesiredAccess = (ACCESS_MASK)OpObj.GetU64Or("desired_access", 0x1FFFFFULL);
    const uint64_t TargetPid = OpObj.GetU64Or("pid", 4920ULL);
    const uint64_t SourcePid = OpObj.GetU64Or("source_pid", GetCurrentBaseCallerPid());
    bool DummyFound = false;
    const bool IsKernelHandle = OpObj.GetBoolOrInt("kernel_handle", false, DummyFound);
    std::string TargetImgName = OpObj.GetString("image_name");
    std::string SourceImgName = OpObj.GetString("source_image_name");

    uint64_t SourceProcUc = FindOrCreateReplayProcess(Uc, SourcePid, 4ULL, SourceImgName);
    uint64_t TargetProcUc = FindOrCreateReplayProcess(Uc, TargetPid, 4ULL, TargetImgName);
    if (!SourceProcUc || !TargetProcUc) {
        Rec.Status = (uint32_t)STATUS_INSUFFICIENT_RESOURCES;
        QueryPerformanceCounter(&T1);
        Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
        KevlarTelemetry::RecordIoctlReplay(Rec);
        return true;
    }

    uint64_t ObjUc = TargetProcUc;
    uint64_t ObjTypeUc = (uint64_t)::PsProcessType;
    uint64_t TempThrUc = 0;
    if (IsThread) {
        TempThrUc = UnicornMem::AllocateVariable(Uc, sizeof(_ETHREAD), "ReplayObETHREAD");
        auto* HostThr = TempThrUc ? (_ETHREAD*)UnicornMem::UcToHost(TempThrUc) : nullptr;
        if (!TempThrUc || !HostThr) {
            Rec.Status = (uint32_t)STATUS_INSUFFICIENT_RESOURCES;
            QueryPerformanceCounter(&T1);
            Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            return true;
        }
        memset(HostThr, 0, sizeof(_ETHREAD));
        HostThr->Tcb.Header.Type = 6;
        HostThr->Tcb.Process = (_KPROCESS*)TargetProcUc;
        HostThr->Tcb.ApcState.Process = (_KPROCESS*)TargetProcUc;
        const uint64_t Tid = OpObj.GetU64Or("tid", 5004ULL);
        OsLayout::SetThreadCid(HostThr, TargetPid, Tid);
        ObjUc = TempThrUc;
        ObjTypeUc = (uint64_t)::PsThreadType;
    }

    auto* HostBaseEth = (_ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC);
    _KPROCESS* SavedProc = nullptr;
    _KPROCESS* SavedApcProc = nullptr;
    HANDLE SavedCidPid = nullptr;
    HANDLE SavedCidTid = nullptr;
    if (HostBaseEth) {
        SavedProc = HostBaseEth->Tcb.Process;
        SavedApcProc = HostBaseEth->Tcb.ApcState.Process;
        SavedCidPid = OsLayout::GetThreadCidProcess(HostBaseEth);
        SavedCidTid = OsLayout::GetThreadCidThread(HostBaseEth);
        HostBaseEth->Tcb.Process = (_KPROCESS*)SourceProcUc;
        HostBaseEth->Tcb.ApcState.Process = (_KPROCESS*)SourceProcUc;
        OsLayout::SetThreadCid(HostBaseEth, SourcePid, SavedCidTid ? (uint64_t)(uintptr_t)SavedCidTid : 8ULL);
    }

    const bool HasCb = ObCallbackManager::HasRegisteredCallbacks();
    ACCESS_MASK GrantedAccess = DesiredAccess;
    if (HasCb) {
        GrantedAccess = ObCallbackManager::DispatchHandleCallbacks(
            Operation, IsKernelHandle, ObjUc, ObjTypeUc, DesiredAccess, SourceProcUc, TargetProcUc, STATUS_SUCCESS);
    }

    if (HostBaseEth) {
        HostBaseEth->Tcb.Process = SavedProc;
        HostBaseEth->Tcb.ApcState.Process = SavedApcProc;
        OsLayout::SetThreadCid(HostBaseEth,
            SavedCidPid ? (uint64_t)(uintptr_t)SavedCidPid : 4ULL,
            SavedCidTid ? (uint64_t)(uintptr_t)SavedCidTid : 8ULL);
    }
    if (TempThrUc) {
        UnicornMem::FreePool(Uc, TempThrUc);
    }

    Rec.Status = HasCb ? 0u : (uint32_t)STATUS_NOT_IMPLEMENTED;
    Rec.Information = (uint64_t)GrantedAccess;
    Rec.HasOutputU32 = true;
    Rec.OutputU32 = GrantedAccess;
    Logger::Log("{GRN}[REPLAY] fire_ob_callback: type=%s op=%u src_pid=%llu dst_pid=%llu desired=0x%08x -> granted=0x%08x{RESET}\n",
        ObjTypeStr.c_str(), Operation, (unsigned long long)SourcePid, (unsigned long long)TargetPid,
        (unsigned)DesiredAccess, (unsigned)GrantedAccess);

    QueryPerformanceCounter(&T1);
    Rec.ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
    KevlarTelemetry::RecordIoctlReplay(Rec);
    return true;
}

} // namespace KevlarSnapshot::detail
