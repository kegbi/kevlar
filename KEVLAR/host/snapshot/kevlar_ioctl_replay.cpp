#include "include/unaligned_io.h"
#include "host/config/kevlar_snapshot.h"
#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/snapshot/kevlar_replay_dirty.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "host/config/mini_json.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/timing_spoof.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/process/unicorn_threading.h"
#include "core/io/io_manager.h"
#include "core/io/ioctl_framing_xxtea.h"
#include "api/io/io_device.h"
#include "api/io/flt_filter.h"
#include "api/ex/ex_misc.h"
#include "api/ke/ke_misc.h"
#include "api/ps/ps_notify.h"
#include "api/ps/ps_process.h"
#include "api/wdf/wdf_loader.h"
#include "include/ntoskrnl_struct.h"
#include "core/loader/os_layout.h"
#include <Logger/Logger.h>
#include <algorithm>
#include <malloc.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>

namespace KevlarSnapshot {

namespace {

std::vector<uint8_t> ParseHexBytes(const std::string& Hex) {
    std::vector<uint8_t> Out;
    for (size_t I = 0; I + 1 < Hex.size();) {
        if (Hex[I] == ' ' || Hex[I] == '\t') { I++; continue; }
        char ByteStr[3] = { Hex[I], Hex[I + 1], 0 };
        Out.push_back((uint8_t)strtoul(ByteStr, nullptr, 16));
        I += 2;
    }
    return Out;
}

void EnsureNtoskrnlRuntimeGlobals(uc_engine* Uc) {
    if (!Uc) return;
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        std::string Lower = Mod.Name;
        for (auto& Ch : Lower) Ch = (char)tolower((unsigned char)Ch);
        if (Lower.find("ntoskrnl") == std::string::npos || !Mod.Pe) continue;
        uint64_t PsExRva = Mod.Pe->GetExport(std::string("PsCreateSystemThreadEx"));
        if (!PsExRva || PsExRva + 0x120 > Mod.Size) break;
        const uint8_t* Img = (const uint8_t*)Mod.Pe->GetMappedImageBase();
        for (size_t Off = 0x60; Off + 11 <= 0x120; Off++) {
            const uint8_t* P = Img + PsExRva + Off;
            if (P[0] == 0x48 && P[1] == 0x8B && P[2] == 0x05 &&
                P[7] == 0x48 && P[8] == 0x8B && P[9] == 0x58 && P[10] == 0x78) {
                int32_t Disp32 = ReadLe<int32_t>(P + 3);
                int64_t GlobalsSigned = (int64_t)PsExRva + (int64_t)Off + 7 + (int64_t)Disp32;
                if (GlobalsSigned > 0 && (uint64_t)GlobalsSigned + 8 <= Mod.Size) {
                    uint64_t GlobalsRva = (uint64_t)GlobalsSigned;
                    uint64_t CurPtr = 0;
                    if (uc_mem_read(Uc, Mod.UcBase + GlobalsRva, &CurPtr, 8) == UC_ERR_OK && CurPtr == 0) {
                        uint64_t FakeSiloUc = UnicornMem::AllocateVariable(Uc, 0x100, "PspHostSiloGlobals");
                        uint8_t* HostSilo = (uint8_t*)UnicornMem::UcToHost(FakeSiloUc);
                        if (HostSilo) {
                            memset(HostSilo, 0, 0x100);
                            uint64_t SysProc = (uint64_t)EPROCESS_BASE_UC;
                            memcpy(HostSilo + 0x78, &SysProc, 8);
                        }
                        uc_mem_write(Uc, Mod.UcBase + GlobalsRva, &FakeSiloUc, 8);
                        Logger::Log("{GRN}[REPLAY] Patched ntoskrnl PspHostSiloGlobals (nt+0x%llx) -> 0x%llx ([+0x78]=0x%llx){RESET}\n",
                            GlobalsRva, FakeSiloUc, (uint64_t)EPROCESS_BASE_UC);
                    }
                }
                break;
            }
        }
        break;
    }
    UnicornEmu::ResolveNtoskrnlIat(Uc);
    UnicornEmu::RefreshIdtForNtoskrnl(Uc);
}

} // namespace

bool ReplayIoctlScript(uc_engine* Uc, const std::string& JsonPath) {
    if (!Uc || JsonPath.empty()) return false;
    std::ifstream In(JsonPath, std::ios::binary);
    if (!In.is_open()) {
        Logger::Log("{RED}[REPLAY] Cannot open %s{RESET}\n", JsonPath.c_str());
        return false;
    }
    std::ostringstream Ss;
    Ss << In.rdbuf();
    std::string Content = Ss.str();
    if (Content.size() >= 3 &&
        (unsigned char)Content[0] == 0xEF &&
        (unsigned char)Content[1] == 0xBB &&
        (unsigned char)Content[2] == 0xBF) {
        Content.erase(0, 3);
    }

    MiniJson::Value Root;
    std::string ParseErr;
    if (!MiniJson::Parse(Content, Root, &ParseErr)) {
        Logger::Log("{RED}[REPLAY] Invalid JSON in %s: %s{RESET}\n", JsonPath.c_str(), ParseErr.c_str());
        return false;
    }
    const MiniJson::Value* OpsArr = nullptr;
    if (Root.IsObject()) {
        const MiniJson::Value* V = Root.Find("ops");
        if (V && V->IsArray()) OpsArr = V;
    } else if (Root.IsArray()) {
        OpsArr = &Root;
    }
    if (!OpsArr) {
        Logger::Log("{RED}[REPLAY] Replay script must be an object with \"ops\" array or a top-level array: %s{RESET}\n", JsonPath.c_str());
        return false;
    }

    uint64_t DevUcAddr = DeviceTracker::GetFirst();
    bool SyntheticDev = false;
    if (!DevUcAddr) {
        auto DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC);
        if (DrvObjHost && DrvObjHost->DeviceObject) {
            DevUcAddr = (uint64_t)DrvObjHost->DeviceObject;
        } else {
            DevUcAddr = UnicornMem::AllocateVariable(Uc, sizeof(_DEVICE_OBJECT) + 0x100, "ReplayFallbackDevice");
            auto RealDev = (_DEVICE_OBJECT*)UnicornMem::UcToHost(DevUcAddr);
            if (RealDev) {
                memset(RealDev, 0, sizeof(_DEVICE_OBJECT) + 0x100);
                RealDev->Type = 3;
                RealDev->Size = sizeof(_DEVICE_OBJECT);
                RealDev->ReferenceCount = 1;
                RealDev->DriverObject = (_DRIVER_OBJECT*)DRIVER_OBJ_BASE_UC;
                RealDev->DeviceExtension = (PVOID)(DevUcAddr + sizeof(_DEVICE_OBJECT));
            }
            SyntheticDev = true;
        }
    }

    uint64_t FileObjUcAddr = IoManager::AllocateFileObject(Uc, DevUcAddr);
    EnsureNtoskrnlRuntimeGlobals(Uc);

    LARGE_INTEGER Freq;
    QueryPerformanceFrequency(&Freq);

    uint64_t LastCtxUcAddr = 0;
    uint32_t LastCtxSize = 0;
    uc_hook CtxMemHook = 0;
    auto TraceState = std::make_shared<detail::CtxMemTraceState>();
    detail::ReplayDirtyState DirtyState;
    std::vector<uint8_t> DrvDataSnapshot;
    struct ReplayUserAlloc { uint64_t Addr = 0; uint64_t Size = 0; void* Host = nullptr; };
    std::vector<ReplayUserAlloc> ReplayUserAllocs;

    auto CleanupReplay = [&]() {
        DirtyState.Cleanup(Uc);
        detail::g_DrvWriteWatch.Enabled = false;
        detail::SetActiveReplayTrace(nullptr);
        detail::RemoveReplayTraceHooks(Uc);
        if (CtxMemHook) { uc_hook_del(Uc, CtxMemHook); CtxMemHook = 0; }
        for (const auto& A : ReplayUserAllocs) {
            UnicornMem::Untrack(A.Addr);
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                uc_mem_unmap(Uc, A.Addr, A.Size);
            }
            if (A.Host) UnicornMem::QuarantineHostBuffer(Uc, A.Host, A.Size);
        }
        ReplayUserAllocs.clear();
        IoManager::FreeFileObject(FileObjUcAddr);
    };

    for (const MiniJson::Value& OpObj : OpsArr->ArrVal) {
        if (!OpObj.IsObject()) continue;
        std::string Op = OpObj.GetString("op");
        if (Op.empty()) continue;

        if (Op == "seed_process_context") {
            uint64_t ListHeadRva = 0;
            const bool HasListHead = OpObj.TryGetU64Field("list_head_rva", ListHeadRva);
            if (!HasListHead || ListHeadRva == 0) {
                Logger::Log("{RED}[REPLAY] seed_process_context requires explicit non-zero list_head_rva{RESET}\n");
                CleanupReplay();
                return false;
            }
            uint32_t CtxSize = (uint32_t)OpObj.GetU64Or("ctx_size", 0x2000ULL);
            uint64_t ListEntryOff = OpObj.GetU64Or("list_entry_off", 0x700ULL);
            uint64_t EprocOff = OpObj.GetU64Or("eprocess_off", 0x0c0ULL);
            uint64_t PidOff = OpObj.GetU64Or("pid_off", 0x2c8ULL);
            uint64_t RefCountOff = OpObj.GetU64Or("refcount_off", 0x6f8ULL);
            uint64_t ClosingOff = OpObj.GetU64Or("closing_off", 0x6fcULL);
            bool DummyFound = false;
            bool TraceCtxMem = OpObj.GetBoolOrInt("trace_ctx_mem", true, DummyFound);

            uint64_t EprocUc = (uint64_t)h_PsGetCurrentProcess();
            uint64_t Pid = (uint64_t)h_PsGetProcessId((_EPROCESS*)EprocUc);
            uint64_t CtxUc = UnicornMem::AllocateVariable(Uc, CtxSize, "SyntheticProcessContext");
            uint8_t* HostCtx = (uint8_t*)UnicornMem::UcToHost(CtxUc);
            if (!CtxUc || !HostCtx) {
                Logger::Log("{RED}[REPLAY] seed_process_context allocation failed{RESET}\n");
                continue;
            }
            memset(HostCtx, 0, CtxSize);
            if (EprocOff + 8 <= CtxSize) memcpy(HostCtx + EprocOff, &EprocUc, 8);
            if (PidOff + 8 <= CtxSize) memcpy(HostCtx + PidOff, &Pid, 8);
            uint32_t InitRef = 1u;
            if (RefCountOff + 4 <= CtxSize) memcpy(HostCtx + RefCountOff, &InitRef, 4);
            if (ClosingOff + 1 <= CtxSize) HostCtx[ClosingOff] = 0u;

            uint64_t HeadUc = DRIVER_BASE_UC + ListHeadRva;
            uint64_t EntryUc = CtxUc + ListEntryOff;
            uint64_t OldFlink = 0;
            uc_mem_read(Uc, HeadUc, &OldFlink, 8);
            if (OldFlink == 0 || OldFlink == HeadUc) {
                uc_mem_write(Uc, EntryUc, &HeadUc, 8);
                uc_mem_write(Uc, EntryUc + 8, &HeadUc, 8);
                uc_mem_write(Uc, HeadUc, &EntryUc, 8);
                uc_mem_write(Uc, HeadUc + 8, &EntryUc, 8);
            } else {
                uc_mem_write(Uc, EntryUc, &OldFlink, 8);
                uc_mem_write(Uc, EntryUc + 8, &HeadUc, 8);
                uc_mem_write(Uc, OldFlink + 8, &EntryUc, 8);
                uc_mem_write(Uc, HeadUc, &EntryUc, 8);
            }

            LastCtxUcAddr = CtxUc;
            LastCtxSize = CtxSize;
            if (CtxMemHook) { uc_hook_del(Uc, CtxMemHook); CtxMemHook = 0; }
            if (TraceCtxMem) {
                {
                    std::lock_guard<std::mutex> Guard(TraceState->Mutex);
                    TraceState->BaseUc = CtxUc; TraceState->Size = CtxSize; TraceState->Count = 0;
                    TraceState->DataCount = 0; TraceState->UsrCount = 0; TraceState->TextBbCount = 0;
                    TraceState->SeenKeys.clear(); TraceState->SeenDataKeys.clear();
                    TraceState->SeenUsrKeys.clear(); TraceState->SeenTextBbs.clear();
                }
                detail::SetActiveReplayTrace(TraceState);
                detail::InstallReplayTraceHooks(Uc);
                uc_hook_add(Uc, &CtxMemHook, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE,
                    (void*)detail::CtxMemTraceCb, nullptr, CtxUc, CtxUc + CtxSize - 1);
            }
            Logger::Log("{GRN}[REPLAY] seed_process_context: ctx=0x%llx eproc=0x%llx pid=%llu head=0x%llx entry=0x%llx{RESET}\n",
                CtxUc, EprocUc, Pid, HeadUc, EntryUc);
            continue;
        }

        if (Op == "fire_process_notify") {
            uint64_t CallbackRva = 0;
            const bool HasExplicitCb = OpObj.Contains("callback_rva");
            if (HasExplicitCb) OpObj.TryGetU64Field("callback_rva", CallbackRva);
            uint64_t ListHeadRva = OpObj.GetU64Or("list_head_rva", 0ULL);
            const bool HasRegisteredNotify = PsNotifyManager::HasProcessNotifyRoutines();
            if ((!HasRegisteredNotify && (!HasExplicitCb || CallbackRva == 0)) || (HasExplicitCb && CallbackRva == 0)) {
                Logger::Log("{RED}[REPLAY] fire_process_notify requires explicit non-zero callback_rva when no notify routine is registered{RESET}\n");
                CleanupReplay();
                return false;
            }
            uint64_t Pid = OpObj.GetU64Or("pid", 4920ULL);
            uint64_t ParentPid = OpObj.GetU64Or("parent_pid", 4ULL);
            uint32_t TimeoutMs = (uint32_t)OpObj.GetU64Or("timeout_ms", 10000ULL);
            bool DummyFound = false;
            bool IsCreate = OpObj.GetBoolOrInt("create", true, DummyFound);
            uint64_t CallbackUc = DRIVER_BASE_UC + CallbackRva;

            _EPROCESS* LookedUpProc = nullptr;
            LookupProcessByProcessIdInternal((HANDLE)(uintptr_t)Pid, &LookedUpProc);
            uint64_t ProcUc = LookedUpProc ? (uint64_t)LookedUpProc : UnicornMem::AllocateVariable(Uc, sizeof(_EPROCESS), "NotifyEPROCESS");
            uint64_t NotifyUc = IsCreate ? UnicornMem::AllocateVariable(Uc, 0x800, "PsCreateNotifyInfo") : 0ULL;
            if (!ProcUc || (IsCreate && !NotifyUc)) {
                Logger::Log("{RED}[REPLAY] fire_process_notify allocation failed{RESET}\n");
                continue;
            }
            auto* HostProc = (_EPROCESS*)UnicornMem::UcToHost(ProcUc);
            if (OsLayout::GetProcessId(HostProc) == nullptr) {
                memset(HostProc, 0, sizeof(_EPROCESS));
                OsLayout::SetProcessId(HostProc, Pid);
                OsLayout::SetProcessCreateTime(HostProc, GetVirtualSystemTime100Ns());
                HostProc->Pcb.DirectoryTableBase = GuestPageTables::AllocateDirectoryTableBaseForPid(Pid);
                uint64_t ProcWlhUc = ProcUc + offsetof(_EPROCESS, Pcb.Header.WaitListHead);
                HostProc->Pcb.Header.WaitListHead.Flink = (PLIST_ENTRY)ProcWlhUc;
                HostProc->Pcb.Header.WaitListHead.Blink = (PLIST_ENTRY)ProcWlhUc;
                RegisterExternalSyntheticProcess(Pid, ProcUc);
            }
            if (IsCreate && Pid != 4ULL && Pid != 0x400ULL && Pid != 0x800ULL) {
                OsLayout::SetParentProcessId(HostProc, ParentPid);
                std::string ProcName = KevlarGlobal::HostProcName.empty() ? "client_app.exe" : KevlarGlobal::HostProcName;
                OsLayout::SetProcessImageFileName(HostProc, ProcName.c_str());
            }

            if (IsCreate && NotifyUc) {
                auto* HostNotify = (uint8_t*)UnicornMem::UcToHost(NotifyUc);
                memset(HostNotify, 0, 0x800);
                std::wstring ImgStr = KevlarGlobal::HostProcPathW.empty()
                    ? L"\\??\\C:\\Program Files\\App\\client_app.exe" : KevlarGlobal::HostProcPathW;
                std::string Narrow = OpObj.GetString("image_name");
                if (!Narrow.empty()) ImgStr = std::wstring(Narrow.begin(), Narrow.end());
                std::wstring DosImg = (ImgStr.rfind(L"\\??\\", 0) == 0) ? ImgStr.substr(4) : ImgStr;
                std::string CmdNarrow = OpObj.GetString("command_line");
                std::wstring CmdStr = CmdNarrow.empty()
                    ? (L"\"" + DosImg + L"\"")
                    : std::wstring(CmdNarrow.begin(), CmdNarrow.end());
                if (ImgStr.size() > 220) ImgStr.resize(220);
                if (CmdStr.size() > 220) CmdStr.resize(220);
                memcpy(HostNotify + 0x80, ImgStr.c_str(), (ImgStr.size() + 1) * sizeof(wchar_t));
                memcpy(HostNotify + 0x300, CmdStr.c_str(), (CmdStr.size() + 1) * sizeof(wchar_t));

                uint16_t ImgLen = (uint16_t)(ImgStr.size() * sizeof(wchar_t));
                uint16_t ImgMax = ImgLen + sizeof(wchar_t);
                uint64_t ImgBufUc = NotifyUc + 0x80;
                memcpy(HostNotify + 0x50, &ImgLen, 2); memcpy(HostNotify + 0x52, &ImgMax, 2); memcpy(HostNotify + 0x58, &ImgBufUc, 8);
                uint16_t CmdLen = (uint16_t)(CmdStr.size() * sizeof(wchar_t));
                uint16_t CmdMax = CmdLen + sizeof(wchar_t);
                uint64_t CmdBufUc = NotifyUc + 0x300;
                memcpy(HostNotify + 0x60, &CmdLen, 2); memcpy(HostNotify + 0x62, &CmdMax, 2); memcpy(HostNotify + 0x68, &CmdBufUc, 8);

                uint64_t NotifyFileObjUc = NotifyUc + 0x600;
                auto* NotifyFo = (_FILE_OBJECT*)(HostNotify + 0x600);
                NotifyFo->Type = 5; // IO_TYPE_FILE
                NotifyFo->Size = (SHORT)sizeof(_FILE_OBJECT);
                NotifyFo->DeviceObject = (_DEVICE_OBJECT*)DevUcAddr;
                NotifyFo->FileName.Length = ImgLen;
                NotifyFo->FileName.MaximumLength = ImgMax;
                NotifyFo->FileName.Buffer = (PWSTR)ImgBufUc;

                uint64_t NiSize = 0x48ULL, CtidProc = ParentPid, CtidThread = 8ULL;
                uint32_t NiFlags = 1u;
                uint64_t ImgUsUc = NotifyUc + 0x50, CmdUsUc = NotifyUc + 0x60;
                memcpy(HostNotify + 0x00, &NiSize, 8); memcpy(HostNotify + 0x08, &NiFlags, 4);
                memcpy(HostNotify + 0x10, &ParentPid, 8); memcpy(HostNotify + 0x18, &CtidProc, 8);
                memcpy(HostNotify + 0x20, &CtidThread, 8); memcpy(HostNotify + 0x28, &NotifyFileObjUc, 8);
                memcpy(HostNotify + 0x30, &ImgUsUc, 8); memcpy(HostNotify + 0x38, &CmdUsUc, 8);
            }

            const bool ShouldRunDirectCb = HasExplicitCb || !HasRegisteredNotify;
            if (ShouldRunDirectCb) {
                if (ListHeadRva != 0) {
                    uint64_t HeadBefore = 0;
                    uc_mem_read(Uc, DRIVER_BASE_UC + ListHeadRva, &HeadBefore, 8);
                }
                Logger::Log("{CYN}[REPLAY] fire_process_notify: cb=drv+0x%llx proc=0x%llx pid=%llu create=%d{RESET}\n",
                    CallbackRva, ProcUc, Pid, (int)IsCreate);
                ThreadContext* CbThr = UnicornThread::CreateEx(CallbackUc, ProcUc, Pid, IsCreate ? NotifyUc : 0ULL, 0, nullptr);
                if (CbThr) {
                    if (CbThr->HostThread) WaitForSingleObject(CbThr->HostThread, TimeoutMs);
                    UnicornThread::Terminate(CbThr, 0);
                }
            }

            NTSTATUS NotifySt = PsNotifyManager::DispatchProcessNotify(
                ProcUc, ParentPid, Pid, IsCreate, NotifyUc, ShouldRunDirectCb ? CallbackUc : 0ULL);
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = "fire_process_notify";
            Rec.Status = (uint32_t)NotifySt;
            Rec.Information = Pid;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            if (NotifyUc) UnicornMem::FreePool(Uc, NotifyUc);
            continue;
        }

        if (Op == "fire_thread_notify") {
            uint64_t Pid = OpObj.GetU64Or("pid", 4920ULL);
            uint64_t Tid = OpObj.GetU64Or("tid", 5004ULL);
            bool DummyFound = false;
            bool IsCreate = OpObj.GetBoolOrInt("create", true, DummyFound);
            bool IsSystem = OpObj.GetBoolOrInt("system_thread", false, DummyFound);
            PsNotifyManager::DispatchThreadNotify(Pid, Tid, IsCreate, IsSystem);
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = "fire_thread_notify";
            Rec.Status = 0;
            Rec.Information = Tid;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            continue;
        }

        if (Op == "fire_image_notify") {
            std::string NarrowName = OpObj.GetString("image_name");
            if (NarrowName.empty()) NarrowName = "\\SystemRoot\\System32\\ntdll.dll";
            std::wstring WideName(NarrowName.begin(), NarrowName.end());
            uint64_t Pid = OpObj.GetU64Or("pid", 4920ULL);
            uint64_t ImgBase = OpObj.GetU64Or("image_base", 0x00007FF810000000ULL);
            uint64_t ImgSize = OpObj.GetU64Or("image_size", 0x200000ULL);
            bool DummyFound = false;
            bool SysMode = OpObj.GetBoolOrInt("system_image", (Pid == 0), DummyFound);
            PsNotifyManager::DispatchLoadImageNotify(WideName, Pid, ImgBase, ImgSize, SysMode);
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = "fire_image_notify";
            Rec.Status = 0;
            Rec.Information = ImgBase;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            continue;
        }

        if (Op == "fire_wdf_device_add") {
            uint64_t DrvObjUc = OpObj.GetU64Or("driver_object", DRIVER_OBJ_BASE_UC);
            uint64_t PdoObjUc = OpObj.GetU64Or("pdo", 0ULL);
            LARGE_INTEGER Wt0, Wt1;
            QueryPerformanceCounter(&Wt0);
            NTSTATUS WdfSt = WdfLoader::FireWdfDeviceAdd(DrvObjUc, PdoObjUc);
            QueryPerformanceCounter(&Wt1);
            if (WdfSt >= 0 && SyntheticDev) {
                uint64_t NewDev = DeviceTracker::GetFirst();
                if (NewDev && NewDev != DevUcAddr) {
                    DevUcAddr = NewDev;
                    SyntheticDev = false;
                    if (auto* HostFo = (_FILE_OBJECT*)UnicornMem::UcToHost(FileObjUcAddr)) {
                        HostFo->DeviceObject = (_DEVICE_OBJECT*)DevUcAddr;
                    }
                }
            }
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = "fire_wdf_device_add";
            Rec.Status = (uint32_t)WdfSt;
            Rec.Information = PdoObjUc;
            Rec.ElapsedMs = (double)(Wt1.QuadPart - Wt0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            Logger::Log("{GRN}[REPLAY] fire_wdf_device_add: drv=0x%llx pdo=0x%llx -> 0x%08x{RESET}\n",
                DrvObjUc, PdoObjUc, (uint32_t)WdfSt);
            continue;
        }

        if (Op == "patch_ctx") {
            if (!LastCtxUcAddr || !LastCtxSize) {
                Logger::Log("{RED}[REPLAY] patch_ctx skipped: no active seeded context{RESET}\n");
                continue;
            }
            uint64_t Off = OpObj.GetU64Or("off", 0ULL);
            uint32_t AllocSize = (uint32_t)OpObj.GetU64Or("alloc_size", 0ULL);
            std::vector<uint8_t> PatchBytes = ParseHexBytes(OpObj.GetString("in_hex"));
            if (AllocSize > 0 && Off + 8 <= LastCtxSize) {
                uint64_t ChildUc = UnicornMem::AllocateVariable(Uc, AllocSize, "CtxChildBuffer");
                uint8_t* ChildHost = (uint8_t*)UnicornMem::UcToHost(ChildUc);
                if (ChildHost) {
                    memset(ChildHost, 0, AllocSize);
                    if (!PatchBytes.empty()) memcpy(ChildHost, PatchBytes.data(), (PatchBytes.size() < AllocSize) ? PatchBytes.size() : AllocSize);
                }
                DirtyState.NotifyHostPreWrite(LastCtxUcAddr + Off, 8);
                uc_mem_write(Uc, LastCtxUcAddr + Off, &ChildUc, 8);
                Logger::Log("{GRN}[REPLAY] patch_ctx alloc: ctx+0x%llx -> child=0x%llx (sz=%u){RESET}\n", Off, ChildUc, AllocSize);
            } else if (!PatchBytes.empty() && Off + PatchBytes.size() <= LastCtxSize) {
                DirtyState.NotifyHostPreWrite(LastCtxUcAddr + Off, PatchBytes.size());
                uc_mem_write(Uc, LastCtxUcAddr + Off, PatchBytes.data(), PatchBytes.size());
                Logger::Log("{GRN}[REPLAY] patch_ctx bytes: ctx+0x%llx (%zu B){RESET}\n", Off, PatchBytes.size());
            } else if (OpObj.Contains("u64") && Off + 8 <= LastCtxSize) {
                uint64_t Val = OpObj.GetU64Or("u64", 0ULL);
                DirtyState.NotifyHostPreWrite(LastCtxUcAddr + Off, 8);
                uc_mem_write(Uc, LastCtxUcAddr + Off, &Val, 8);
                Logger::Log("{GRN}[REPLAY] patch_ctx u64: ctx+0x%llx = 0x%llx{RESET}\n", Off, Val);
            } else if (OpObj.Contains("u32") && Off + 4 <= LastCtxSize) {
                uint32_t Val = (uint32_t)OpObj.GetU64Or("u32", 0ULL);
                DirtyState.NotifyHostPreWrite(LastCtxUcAddr + Off, 4);
                uc_mem_write(Uc, LastCtxUcAddr + Off, &Val, 4);
                Logger::Log("{GRN}[REPLAY] patch_ctx u32: ctx+0x%llx = 0x%x{RESET}\n", Off, Val);
            }
            continue;
        }

        if (Op == "watch_drv_writes") {
            uint64_t LoRva = 0, HiRva = 0;
            const bool HasLo = OpObj.TryGetU64Field("rva_lo", LoRva);
            const bool HasHi = OpObj.TryGetU64Field("rva_hi", HiRva);
            if (!HasLo || !HasHi || HiRva <= LoRva) {
                Logger::Log("{RED}[REPLAY] watch_drv_writes requires explicit rva_lo/rva_hi with rva_hi > rva_lo{RESET}\n");
                CleanupReplay();
                return false;
            }
            bool BoolFound = false;
            bool AlsoWatchList = OpObj.GetBoolOrInt("also_watch_list", false, BoolFound);
            uint64_t ListRva = OpObj.GetU64Or("list_rva", 0ULL);
            bool WatchList = (ListRva != 0) && (!BoolFound || AlsoWatchList);
            {
                std::lock_guard<std::mutex> Guard(detail::g_DrvWriteWatch.Mutex);
                detail::g_DrvWriteWatch.Enabled = true;
                detail::g_DrvWriteWatch.LoRva = LoRva;
                detail::g_DrvWriteWatch.HiRva = HiRva;
                detail::g_DrvWriteWatch.WatchList = WatchList;
                detail::g_DrvWriteWatch.ListRva = ListRva;
                detail::g_DrvWriteWatch.Count = 0;
                detail::g_DrvWriteWatch.Seen.clear();
            }
            detail::InstallReplayTraceHooks(Uc);
            Logger::Log("{GRN}[REPLAY] watch_drv_writes: drv+0x%llx..0x%llx (list=0x%llx %d){RESET}\n",
                LoRva, HiRva, ListRva, (int)WatchList);
            continue;
        }

        if (Op == "sleep_ms") {
            uint32_t Ms = (uint32_t)OpObj.GetU64Or("ms", 500ULL);
            Sleep(Ms);
            Logger::Log("{GRN}[REPLAY] sleep_ms: %u{RESET}\n", Ms);
            continue;
        }

        if (Op == "snapshot_drv_data") {
            const auto& Spans = KevlarGlobal::LayoutSpans;
            const size_t DataSz = (Spans.DataEndRva > Spans.DataStartRva) ? (size_t)(Spans.DataEndRva - Spans.DataStartRva) : 0x100000;
            DrvDataSnapshot.assign(DataSz, 0);
            if (uc_mem_read(Uc, DRIVER_BASE_UC + Spans.DataStartRva, DrvDataSnapshot.data(), DataSz) == UC_ERR_OK) {
                Logger::Log("{GRN}[REPLAY] snapshot_drv_data: %zu B{RESET}\n", DrvDataSnapshot.size());
            } else {
                Logger::Log("{RED}[REPLAY] snapshot_drv_data failed{RESET}\n");
                DrvDataSnapshot.clear();
            }
            continue;
        }

        if (Op == "diff_drv_data") {
            const auto& Spans = KevlarGlobal::LayoutSpans;
            const size_t DataSz = (Spans.DataEndRva > Spans.DataStartRva) ? (size_t)(Spans.DataEndRva - Spans.DataStartRva) : 0x100000;
            if (DrvDataSnapshot.size() != DataSz) { Logger::Log("{RED}[REPLAY] diff_drv_data skipped: no snapshot{RESET}\n"); continue; }
            std::vector<uint8_t> Cur(DataSz, 0);
            if (uc_mem_read(Uc, DRIVER_BASE_UC + Spans.DataStartRva, Cur.data(), DataSz) != UC_ERR_OK) {
                Logger::Log("{RED}[REPLAY] diff_drv_data read failed{RESET}\n");
                continue;
            }
            uint32_t ChangedQwords = 0;
            for (size_t Off = 0; Off + 8 <= DataSz; Off += 8) {
                uint64_t OldQ = 0, NewQ = 0;
                memcpy(&OldQ, DrvDataSnapshot.data() + Off, 8);
                memcpy(&NewQ, Cur.data() + Off, 8);
                if (OldQ != NewQ) {
                    if (ChangedQwords < 300) Logger::Log("[DATA_DIFF] drv+0x%llx: 0x%016llx -> 0x%016llx\n", (uint64_t)(Spans.DataStartRva + Off), OldQ, NewQ);
                    ChangedQwords++;
                }
            }
            Logger::Log("[DATA_DIFF_SUMMARY] changed_qwords=%u\n", ChangedQwords);
            continue;
        }

        if (Op == "trace_mem") {
            {
                std::lock_guard<std::mutex> Guard(TraceState->Mutex);
                TraceState->DataCount = 0; TraceState->UsrCount = 0; TraceState->TextBbCount = 0;
                TraceState->SeenDataKeys.clear(); TraceState->SeenUsrKeys.clear(); TraceState->SeenTextBbs.clear();
            }
            detail::SetActiveReplayTrace(TraceState);
            detail::InstallReplayTraceHooks(Uc);
            Logger::Log("{GRN}[REPLAY] trace_mem enabled{RESET}\n");
            continue;
        }

        if (Op == "alloc_usermode") {
            uint64_t ReqAddr = OpObj.GetU64Or("addr", 0ULL);
            uint32_t Size = (uint32_t)OpObj.GetU64Or("size", 0x1000ULL);
            if (Size == 0) Size = 0x1000;
            uint64_t AlignedSz = ((uint64_t)Size + 0xFFFULL) & ~0xFFFULL;
            if (ReqAddr == 0 || ReqAddr >= 0x7FFFFFFE0000ULL) {
                Logger::Log("{RED}[REPLAY] alloc_usermode invalid addr 0x%llx{RESET}\n", ReqAddr);
                continue;
            }
            void* HostAlloc = _aligned_malloc((size_t)AlignedSz, 0x1000);
            if (HostAlloc) {
                memset(HostAlloc, 0, (size_t)AlignedSz);
                uc_err MapErr;
                {
                    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                    MapErr = uc_mem_map_ptr(Uc, ReqAddr, AlignedSz, UC_PROT_READ | UC_PROT_WRITE, HostAlloc);
                }
                if (MapErr == UC_ERR_OK) {
                    UnicornMem::TrackExistingRegion(ReqAddr, HostAlloc, AlignedSz, "ReplayUsermodeBuf", UC_PROT_READ | UC_PROT_WRITE);
                    ReplayUserAllocs.push_back({ ReqAddr, AlignedSz, HostAlloc });
                    Logger::Log("{GRN}[REPLAY] alloc_usermode: addr=0x%llx size=0x%llx{RESET}\n", ReqAddr, AlignedSz);
                } else {
                    _aligned_free(HostAlloc);
                    Logger::Log("{RED}[REPLAY] alloc_usermode uc_mem_map_ptr failed: %s (addr=0x%llx){RESET}\n", uc_strerror(MapErr), ReqAddr);
                }
            }
            continue;
        }

        if (Op == "dump_mem") {
            uint64_t Addr = OpObj.GetU64Or("addr", 0ULL);
            uint32_t Size = (uint32_t)OpObj.GetU64Or("size", 0ULL);
            std::string OutPath = OpObj.GetString("out_file");
            if (Addr != 0 && Size > 0 && Size <= 16u * 1024u * 1024u) {
                std::vector<uint8_t> Dump(Size, 0);
                if (uc_mem_read(Uc, Addr, Dump.data(), Size) == UC_ERR_OK) {
                    uint32_t NonZeroDwords = 0;
                    for (size_t i = 0; i + 4 <= Dump.size(); i += 4) {
                        uint32_t v = 0;
                        memcpy(&v, Dump.data() + i, 4);
                        if (v != 0) NonZeroDwords++;
                    }
                    Logger::Log("{GRN}[DUMP_MEM] addr=0x%llx size=%u nonzero_dwords=%u{RESET}\n", Addr, Size, NonZeroDwords);
                    if (!OutPath.empty()) {
                        std::ofstream OutF(OutPath, std::ios::binary | std::ios::trunc);
                        if (OutF.is_open()) OutF.write((const char*)Dump.data(), Size);
                    }
                } else {
                    Logger::Log("{RED}[DUMP_MEM] uc_mem_read failed addr=0x%llx size=%u{RESET}\n", Addr, Size);
                }
            }
            continue;
        }

        if (Op == "set_debug_port") {
            uint64_t Val = OpObj.GetU64Or("value", 0ULL);
            KevlarGlobal::SyntheticDebugPort = Val;
            Logger::Log("{GRN}[REPLAY] set_debug_port: 0x%llx{RESET}\n", Val);
            continue;
        }

        if (Op == "shutdown") {
            uint32_t OpTimeoutMs = (uint32_t)OpObj.GetU64Or("timeout_ms", 0ULL);
            uint32_t PrevTimeoutMs = KevlarGlobal::IoctlWaitTimeoutMs;
            KevlarGlobal::IoctlWaitTimeoutMs = OpTimeoutMs ? OpTimeoutMs : (std::max)(PrevTimeoutMs, 15000u);
            LARGE_INTEGER St0, St1;
            QueryPerformanceCounter(&St0);
            bool PrevStop = KevlarGlobal::StopRequested;
            KevlarGlobal::StopRequested = false;
            uint32_t DispatchedCnt = IoDispatchRegisteredShutdownNotifications();
            NTSTATUS ShutSt = STATUS_SUCCESS;
            if (DispatchedCnt == 0) {
                auto Res = IoManager::DispatchShutdown(DevUcAddr);
                ShutSt = Res.Status;
                if (Res.Status >= 0) DispatchedCnt = 1;
            }
            KevlarGlobal::StopRequested = PrevStop;
            KevlarGlobal::IoctlWaitTimeoutMs = PrevTimeoutMs;
            QueryPerformanceCounter(&St1);
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = "shutdown";
            Rec.Status = (uint32_t)ShutSt;
            Rec.Information = DispatchedCnt;
            Rec.ElapsedMs = (double)(St1.QuadPart - St0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            Logger::Log("{GRN}[REPLAY] shutdown: count=%u -> 0x%08x{RESET}\n", DispatchedCnt, (uint32_t)ShutSt);
            continue;
        }

        if (Op == "unload") {
            uint32_t OpTimeoutMs = (uint32_t)OpObj.GetU64Or("timeout_ms", 0ULL);
            uint32_t PrevTimeoutMs = KevlarGlobal::IoctlWaitTimeoutMs;
            KevlarGlobal::IoctlWaitTimeoutMs = OpTimeoutMs ? OpTimeoutMs : (std::max)(PrevTimeoutMs, 15000u);
            auto* DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC);
            uint64_t UnloadFn = DrvObjHost ? (uint64_t)DrvObjHost->DriverUnload : 0;
            KevlarTelemetry::SetDriverUnloadAddr(UnloadFn);
            LARGE_INTEGER Ut0, Ut1;
            QueryPerformanceCounter(&Ut0);
            NTSTATUS UnloadSt = (NTSTATUS)0xC0000010L;
            bool PrevStop = KevlarGlobal::StopRequested;
            KevlarGlobal::StopRequested = false;
            if (IoDispatchRegisteredShutdownNotifications() > 0) {
                UnloadSt = STATUS_SUCCESS;
            }
            if (FltTriggerFilterUnload(1u)) {
                UnloadSt = STATUS_SUCCESS;
                KevlarTelemetry::SetDriverUnloadInfo(UnloadFn, true);
            }
            if (UnloadFn != 0) {
                if (UnicornEmu::InvokeGuestFunction(UnloadFn, DRIVER_OBJ_BASE_UC, 0, 0, 0, 1, nullptr, 0)) {
                    UnloadSt = STATUS_SUCCESS;
                    KevlarTelemetry::SetDriverUnloadInfo(UnloadFn, true);
                    KevlarTelemetry::RecordCallback("DriverUnload", UnloadFn, 0, "replay_unload");
                }
            }
            KevlarGlobal::StopRequested = PrevStop;
            KevlarGlobal::IoctlWaitTimeoutMs = PrevTimeoutMs;
            QueryPerformanceCounter(&Ut1);
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = "unload";
            Rec.Status = (uint32_t)UnloadSt;
            Rec.ElapsedMs = (double)(Ut1.QuadPart - Ut0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            Logger::Log("{GRN}[REPLAY] unload: fn=0x%llx -> 0x%08x{RESET}\n", UnloadFn, (uint32_t)UnloadSt);
            continue;
        }

        if (Op == "fire_ex_callback" || Op == "fire_power_state" || Op == "fire_processor_add" || Op == "fire_set_system_time") {
            LARGE_INTEGER Ct0, Ct1;
            QueryPerformanceCounter(&Ct0);
            uint32_t Fired = 0;
            if (Op == "fire_power_state") {
                uint64_t Arg1 = OpObj.GetU64Or("arg1", 3ULL);
                uint64_t Arg2 = OpObj.GetU64Or("arg2", 1ULL);
                Fired = ExFireNamedSystemCallback(L"\\callback\\powerstate", (PVOID)Arg1, (PVOID)Arg2);
            } else if (Op == "fire_processor_add") {
                uint32_t CpuIdx = (uint32_t)OpObj.GetU64Or("cpu", 0ULL);
                Fired = KeFireProcessorAddNotification(CpuIdx);
            } else if (Op == "fire_set_system_time") {
                if (OpObj.Contains("system_time_100ns")) {
                    int64_t NewSys = (int64_t)OpObj.GetU64Or("system_time_100ns", (uint64_t)GetVirtualSystemTime100Ns());
                    SetVirtualSystemTime100Ns(NewSys, nullptr);
                } else if (OpObj.Contains("delta_100ns")) {
                    int64_t Delta = (int64_t)OpObj.GetU64Or("delta_100ns", 0ULL);
                    SetVirtualSystemTime100Ns(GetVirtualSystemTime100Ns() + Delta, nullptr);
                }
                Fired = ExFireNamedSystemCallback(L"\\callback\\setsystemtime", nullptr, nullptr);
            } else {
                std::string RawName = OpObj.GetString("name");
                std::wstring WName(RawName.begin(), RawName.end());
                uint64_t Arg1 = OpObj.GetU64Or("arg1", 0ULL);
                uint64_t Arg2 = OpObj.GetU64Or("arg2", 0ULL);
                Fired = ExFireNamedSystemCallback(WName, (PVOID)Arg1, (PVOID)Arg2);
            }
            QueryPerformanceCounter(&Ct1);
            KevlarTelemetry::IoctlReplayRecord Rec;
            Rec.Op = Op;
            Rec.Status = 0;
            Rec.Information = Fired;
            Rec.ElapsedMs = (double)(Ct1.QuadPart - Ct0.QuadPart) * 1000.0 / (double)Freq.QuadPart;
            KevlarTelemetry::RecordIoctlReplay(Rec);
            Logger::Log("{GRN}[REPLAY] %s -> fired=%u{RESET}\n", Op.c_str(), Fired);
            continue;
        }

        if (detail::TryHandleFltReplayOp(Uc, Op, OpObj, Freq)) continue;
        if (detail::TryHandleNetReplayOp(Uc, Op, OpObj, Freq)) continue;
        if (detail::TryHandleObReplayOp(Uc, Op, OpObj, Freq)) continue;
        if (detail::TryHandleSysReplayOp(Uc, Op, OpObj, Freq)) continue;
        if (detail::TryHandleDirtyReplayOp(Uc, Op, OpObj, Freq, DirtyState)) continue;

        if (Op == "patch_drv") {
            uint64_t Rva = OpObj.GetU64Or("rva", 0ULL);
            uint32_t AllocSize = (uint32_t)OpObj.GetU64Or("alloc_size", 0ULL);
            std::vector<uint8_t> PatchBytes = ParseHexBytes(OpObj.GetString("in_hex"));
            uint64_t TargetUc = DRIVER_BASE_UC + Rva;
            if (AllocSize > 0) {
                uint64_t ChildUc = UnicornMem::AllocateVariable(Uc, AllocSize, "DrvChildBuffer");
                uint8_t* ChildHost = (uint8_t*)UnicornMem::UcToHost(ChildUc);
                if (ChildHost) {
                    memset(ChildHost, 0, AllocSize);
                    if (!PatchBytes.empty()) memcpy(ChildHost, PatchBytes.data(), (PatchBytes.size() < AllocSize) ? PatchBytes.size() : AllocSize);
                }
                DirtyState.NotifyHostPreWrite(TargetUc, 8);
                uc_mem_write(Uc, TargetUc, &ChildUc, 8);
                Logger::Log("{GRN}[REPLAY] patch_drv alloc: drv+0x%llx -> child=0x%llx (sz=%u){RESET}\n", Rva, ChildUc, AllocSize);
            } else if (!PatchBytes.empty()) {
                DirtyState.NotifyHostPreWrite(TargetUc, PatchBytes.size());
                uc_mem_write(Uc, TargetUc, PatchBytes.data(), PatchBytes.size());
                Logger::Log("{GRN}[REPLAY] patch_drv bytes: drv+0x%llx (%zu B){RESET}\n", Rva, PatchBytes.size());
            } else if (OpObj.Contains("u64")) {
                uint64_t Val = OpObj.GetU64Or("u64", 0ULL);
                DirtyState.NotifyHostPreWrite(TargetUc, 8);
                uc_mem_write(Uc, TargetUc, &Val, 8);
                Logger::Log("{GRN}[REPLAY] patch_drv u64: drv+0x%llx = 0x%llx{RESET}\n", Rva, Val);
            } else if (OpObj.Contains("u32")) {
                uint32_t Val = (uint32_t)OpObj.GetU64Or("u32", 0ULL);
                DirtyState.NotifyHostPreWrite(TargetUc, 4);
                uc_mem_write(Uc, TargetUc, &Val, 4);
                Logger::Log("{GRN}[REPLAY] patch_drv u32: drv+0x%llx = 0x%x{RESET}\n", Rva, Val);
            } else if (OpObj.Contains("u16")) {
                uint16_t Val = (uint16_t)OpObj.GetU64Or("u16", 0ULL);
                DirtyState.NotifyHostPreWrite(TargetUc, 2);
                uc_mem_write(Uc, TargetUc, &Val, 2);
                Logger::Log("{GRN}[REPLAY] patch_drv u16: drv+0x%llx = 0x%x{RESET}\n", Rva, Val);
            } else if (OpObj.Contains("u8")) {
                uint8_t Val = (uint8_t)OpObj.GetU64Or("u8", 0ULL);
                DirtyState.NotifyHostPreWrite(TargetUc, 1);
                uc_mem_write(Uc, TargetUc, &Val, 1);
                Logger::Log("{GRN}[REPLAY] patch_drv u8: drv+0x%llx = 0x%x{RESET}\n", Rva, Val);
            }
            continue;
        }

        uint32_t IoctlCode = (uint32_t)OpObj.GetU64Or("ioctl", 0ULL);
        uint32_t OutLen = (uint32_t)OpObj.GetU64Or("out_len", 256ULL);
        std::vector<uint8_t> InBytes = ParseHexBytes(OpObj.GetString("in_hex"));
        if (InBytes.empty()) {
            std::string InFile = OpObj.GetString("in_file");
            if (!InFile.empty()) {
                std::ifstream BinIn(InFile, std::ios::binary | std::ios::ate);
                if (BinIn.is_open()) {
                    std::streamsize Sz = BinIn.tellg();
                    if (Sz > 0) { BinIn.seekg(0, std::ios::beg); InBytes.resize((size_t)Sz); BinIn.read((char*)InBytes.data(), Sz); }
                    Logger::Log("{GRN}[REPLAY] in_file loaded: %s (%zu B){RESET}\n", InFile.c_str(), InBytes.size());
                } else {
                    Logger::Log("{RED}[REPLAY] cannot open in_file: %s{RESET}\n", InFile.c_str());
                }
            }
        }
        std::vector<uint8_t> OutBuf(OutLen > 0 ? OutLen : 1, 0);
        uint32_t CustomTimeoutMs = (uint32_t)OpObj.GetU64Or("timeout_ms", 0ULL);
        unsigned int SavedTimeoutMs = KevlarGlobal::IoctlWaitTimeoutMs;
        if (CustomTimeoutMs > 0) KevlarGlobal::IoctlWaitTimeoutMs = CustomTimeoutMs;

        bool BoolFound = false;
        bool InPlace = OpObj.GetBoolOrInt("in_place", false, BoolFound);
        bool DumpFullOutput = OpObj.GetBoolOrInt("dump_full_output", false, BoolFound);
        std::string DumpOutputFile = OpObj.GetString("dump_output_file");

        const bool HasXxteaBytes = OpObj.Contains("xxtea_bytes");
        const bool HasXxteaRounds = OpObj.Contains("xxtea_rounds");
        const bool HasBufXor = OpObj.Contains("xxtea_buf_xor");
        const bool HasPidXor = OpObj.Contains("xxtea_pid_xor");
        const bool HasKeyWord3 = OpObj.Contains("xxtea_key_word3");
        const bool AnyXxtea = HasXxteaBytes || HasXxteaRounds || HasBufXor || HasPidXor || HasKeyWord3;

        uint64_t XxteaBytes64 = 0, XxteaRounds64 = 0, BufXor = 0, PidXor = 0, KeyWord3 = 0;
        KevlarIoctlFraming::XxteaSeedConfig SeedCfg;
        if (AnyXxtea) {
            bool OkBytes = OpObj.TryGetU64Field("xxtea_bytes", XxteaBytes64);
            bool OkRounds = OpObj.TryGetU64Field("xxtea_rounds", XxteaRounds64);
            bool OkBufXor = OpObj.TryGetU64Field("xxtea_buf_xor", BufXor);
            bool OkPidXor = OpObj.TryGetU64Field("xxtea_pid_xor", PidXor);
            bool OkKeyWord3 = OpObj.TryGetU64Field("xxtea_key_word3", KeyWord3);
            if (!(OkBytes && XxteaBytes64 >= 8 && (XxteaBytes64 % 4u) == 0u &&
                  OkRounds && XxteaRounds64 > 0u &&
                  OkBufXor && OkPidXor && OkKeyWord3)) {
                Logger::Log("{RED}[REPLAY] XXTEA framing requires all of xxtea_bytes (>=8, mult of 4), xxtea_rounds (>0), xxtea_buf_xor, xxtea_pid_xor, xxtea_key_word3{RESET}\n");
                CleanupReplay();
                return false;
            }
            SeedCfg.BufXorSeed = BufXor;
            SeedCfg.PidXorSeed = (uint32_t)PidXor;
            SeedCfg.KeyWord3 = (uint32_t)KeyWord3;
        }
        const bool UseXxtea = AnyXxtea;

        uint64_t CustomHandleAccess64 = 0xC0100080u;
        const bool HasCustomHandleAccess = OpObj.TryGetU64Field("handle_access", CustomHandleAccess64);
        const uint32_t CustomHandleAccess = (uint32_t)CustomHandleAccess64;
        if (HasCustomHandleAccess && FileObjUcAddr) {
            if (auto* HostFo = (_FILE_OBJECT*)UnicornMem::UcToHost(FileObjUcAddr)) {
                HostFo->ReadAccess = ((CustomHandleAccess & (GENERIC_READ | GENERIC_ALL | FILE_READ_DATA | MAXIMUM_ALLOWED)) != 0) ? 1 : 0;
                HostFo->WriteAccess = ((CustomHandleAccess & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | MAXIMUM_ALLOWED)) != 0) ? 1 : 0;
            }
        }

        uint64_t BufUcAddr = 0;
        LARGE_INTEGER T0, T1;
        QueryPerformanceCounter(&T0);
        IoManager::DispatchResult Res = {};
        ULONG BytesRet = 0;
        if (Op == "create") Res = IoManager::DispatchCreate(DevUcAddr, FileObjUcAddr);
        else if (Op == "close") Res = IoManager::DispatchClose(DevUcAddr, FileObjUcAddr);
        else if (Op == "cleanup") Res = IoManager::DispatchCleanup(DevUcAddr, FileObjUcAddr);
        else if (Op == "read") {
            int64_t Offset = (int64_t)OpObj.GetU64Or("offset", 0ULL);
            Res = IoManager::DispatchRead(DevUcAddr, FileObjUcAddr, OutBuf.data(), OutLen, Offset, &BytesRet);
        } else if (Op == "write") {
            int64_t Offset = (int64_t)OpObj.GetU64Or("offset", 0ULL);
            Res = IoManager::DispatchWrite(
                DevUcAddr, FileObjUcAddr,
                InBytes.empty() ? nullptr : InBytes.data(), (ULONG)InBytes.size(),
                Offset, &BytesRet);
        } else if (Op == "ioctl") {
            const ULONG ReqAcc = (IoctlCode >> 14) & 3u;
            bool DeniedByHandle = false;
            if (HasCustomHandleAccess && ReqAcc != 0 && FileObjUcAddr) {
                if (const auto* HostFo = (const _FILE_OBJECT*)UnicornMem::UcToHost(FileObjUcAddr)) {
                    if (((ReqAcc & 1u) && !HostFo->ReadAccess) || ((ReqAcc & 2u) && !HostFo->WriteAccess)) {
                        DeniedByHandle = true;
                    }
                }
            }
            if (DeniedByHandle) {
                Res.Status = (NTSTATUS)0xC0000022L;
            } else {
                Res = IoManager::DispatchDeviceIoControlEx(
                    DevUcAddr, FileObjUcAddr, IoctlCode,
                    InBytes.empty() ? nullptr : InBytes.data(), (ULONG)InBytes.size(),
                    OutBuf.data(), OutLen, &BytesRet,
                    InPlace, &BufUcAddr,
                    UseXxtea ? (uint32_t)XxteaBytes64 : 0u,
                    UseXxtea ? (uint32_t)XxteaRounds64 : 0u,
                    UseXxtea ? &SeedCfg : nullptr);
            }
        } else {
            Res.Status = 0xC000000D;
        }
        if (HasCustomHandleAccess && FileObjUcAddr) {
            if (auto* HostFo = (_FILE_OBJECT*)UnicornMem::UcToHost(FileObjUcAddr)) {
                HostFo->ReadAccess = 1;
                HostFo->WriteAccess = 1;
            }
        }
        QueryPerformanceCounter(&T1);
        KevlarGlobal::IoctlWaitTimeoutMs = SavedTimeoutMs;
        if (detail::g_DrvWriteWatch.Enabled && Op == "ioctl" && detail::g_DrvWriteWatch.HiRva > detail::g_DrvWriteWatch.LoRva) {
            const uint64_t WatchSpan = detail::g_DrvWriteWatch.HiRva - detail::g_DrvWriteWatch.LoRva;
            const size_t QwordCount = (size_t)(WatchSpan / 8);
            if (QwordCount > 0 && QwordCount <= 0x10000) {
                std::vector<uint64_t> DumpBuf(QwordCount, 0);
                if (uc_mem_read(Uc, DRIVER_BASE_UC + detail::g_DrvWriteWatch.LoRva, DumpBuf.data(), QwordCount * 8) == UC_ERR_OK) {
                    for (size_t Qi = 0; Qi < QwordCount; ++Qi) {
                        if (DumpBuf[Qi] != 0)
                            Logger::Log("[DRV_POST 0x%08x] drv+0x%llx = 0x%016llx\n",
                                IoctlCode, detail::g_DrvWriteWatch.LoRva + Qi * 8, DumpBuf[Qi]);
                    }
                } else {
                    for (uint64_t Rva = detail::g_DrvWriteWatch.LoRva; Rva + 8 <= detail::g_DrvWriteWatch.HiRva; Rva += 8) {
                        uint64_t Qv = 0;
                        if (uc_mem_read(Uc, DRIVER_BASE_UC + Rva, &Qv, 8) == UC_ERR_OK && Qv != 0)
                            Logger::Log("[DRV_POST 0x%08x] drv+0x%llx = 0x%016llx\n", IoctlCode, Rva, Qv);
                    }
                }
            }
        }
        double ElapsedMs = (double)(T1.QuadPart - T0.QuadPart) * 1000.0 / (double)Freq.QuadPart;

        KevlarTelemetry::IoctlReplayRecord Rec;
        Rec.Op = Op; Rec.IoctlCode = IoctlCode; Rec.Status = (uint32_t)Res.Status;
        Rec.Information = (uint64_t)Res.Information; Rec.TimedOut = Res.TimedOut;
        Rec.ElapsedMs = ElapsedMs; Rec.UsedSyntheticDevice = SyntheticDev;
        Rec.InPlace = InPlace; Rec.XxteaFramed = UseXxtea;
        Rec.BufferUcAddr = BufUcAddr;
        const bool IsOutputOp = (Op == "ioctl" || Op == "read");
        bool HasOutData = (BytesRet > 0) || (Rec.XxteaFramed && Res.Status == 0 && OutLen >= 4);
        if (IsOutputOp && HasOutData && OutLen >= 4) {
            Rec.HasOutputU32 = true;
            Rec.OutputU32 = (uint32_t)OutBuf[0] | ((uint32_t)OutBuf[1] << 8) | ((uint32_t)OutBuf[2] << 16) | ((uint32_t)OutBuf[3] << 24);
        }
        static constexpr char kHexDigits[] = "0123456789abcdef";
        auto AppendHexBytes = [](std::string& Out, const uint8_t* Data, size_t Len) {
            const size_t OldSize = Out.size();
            Out.resize(OldSize + Len * 2);
            char* Dst = Out.data() + OldSize;
            for (size_t I = 0; I < Len; ++I) {
                const uint8_t B = Data[I];
                Dst[I * 2] = kHexDigits[B >> 4];
                Dst[I * 2 + 1] = kHexDigits[B & 0x0F];
            }
        };
        if (IsOutputOp && HasOutData && OutLen > 0) {
            ULONG HeadLen = (BytesRet > 0 && BytesRet < OutLen) ? BytesRet : OutLen;
            if (HeadLen > 32) HeadLen = 32;
            AppendHexBytes(Rec.OutputHeadHex, OutBuf.data(), HeadLen);
        }
        if (Op == "ioctl" && DumpFullOutput && OutLen > 0) {
            ULONG FullLen = (OutLen > 4096) ? 4096 : OutLen;
            AppendHexBytes(Rec.OutputFullHex, OutBuf.data(), FullLen);
        }
        if (Op == "ioctl" && !DumpOutputFile.empty() && OutLen > 0) {
            ULONG WriteLen = (BytesRet > 0 && BytesRet <= OutLen) ? BytesRet : OutLen;
            std::ofstream BinOut(DumpOutputFile, std::ios::binary);
            if (BinOut.is_open()) {
                BinOut.write((const char*)OutBuf.data(), WriteLen);
                Logger::Log("{GRN}[REPLAY] dump_output_file: %s (%u B){RESET}\n", DumpOutputFile.c_str(), WriteLen);
            } else {
                Logger::Log("{RED}[REPLAY] cannot open dump_output_file: %s{RESET}\n", DumpOutputFile.c_str());
            }
        }
        KevlarTelemetry::RecordIoctlReplay(Rec);
        detail::MaybeAutoResetAfterOp(Uc, Op, DirtyState);
    }

    CleanupReplay();
    KevlarGlobal::StopRequested = true;
    return true;
}

} // namespace KevlarSnapshot
