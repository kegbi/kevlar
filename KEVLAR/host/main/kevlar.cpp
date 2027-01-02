#include <cassert>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <intrin.h>
#include <iostream>
#include <mutex>
#include <thread>
#include <atomic>

#include <PEMapper/pefile.h>

#include <Logger/Logger.h>
#include <SymParser/symparser.hpp>

#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "host/config/kevlar_snapshot.h"
#include "host/main/kevlar_cli.h"
#include "host/main/kevlar_vreg_seed.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/whp_dynload.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "core/loader/environment.h"
#include "core/loader/kernel_structs.h"

#include "host/providers/ntoskrnl_provider.h"
#include "host/providers/static_export_provider.h"
#include "host/providers/provider.h"
#include "core/registry/virtual_fs.h"
#include "core/debug/gdb_stub.h"
#include "core/coverage/edge_coverage.h"
#include "core/diagnostics/exec_trace.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/hash_fastpath.h"
#include "api/io/io_device.h"
#include "api/nt/nt_memory.h"
#include "api/ob/ob_directory.h"
#include "api/io/flt_filter.h"
#include "api/ke/ke_timer.h"
#include "api/ps/ci_policy.h"
#include "api/tbs/tbs_tpm.h"

__forceinline void InitExeDir() {
    char ExePath[MAX_PATH] = { 0 };
    GetModuleFileNameA(NULL, ExePath, MAX_PATH);
    std::string ExePathStr = ExePath;
    auto LastSlash = ExePathStr.find_last_of("\\/");
    if (LastSlash != std::string::npos)
        KevlarGlobal::ExeDir = ExePathStr.substr(0, LastSlash + 1);
    else
        KevlarGlobal::ExeDir = ".\\";
}

static void WriteStderrRaw(const char* Msg, size_t Len) {
    HANDLE H = GetStdHandle(STD_ERROR_HANDLE);
    if (H && H != INVALID_HANDLE_VALUE && Msg && Len > 0) {
        DWORD Written = 0;
        WriteFile(H, Msg, (DWORD)Len, &Written, nullptr);
    }
}

struct KevlarSessionGuard {
    bool Active = false;
    ~KevlarSessionGuard() {
        if (Active) {
            HashFastpath::LogStats();
            HashFastpath::Reset();
            UnicornEmu::Shutdown();
            UnicornEmu::CloseModReadLog();
        }
    }
};

int main(int Argc, char* Argv[]) {
    std::set_terminate([]() {
        char Buf[128] = {};
        int N = snprintf(Buf, sizeof(Buf), "=== std::terminate() called === (thread %lu)\n", (unsigned long)GetCurrentThreadId());
        if (N > 0) WriteStderrRaw(Buf, (size_t)N);
        abort();
    });

    _set_abort_behavior(0, _WRITE_ABORT_MSG);

    SetUnhandledExceptionFilter([](EXCEPTION_POINTERS* ExInfo) -> LONG {
        auto Rec = ExInfo->ExceptionRecord;
        auto Ctx = ExInfo->ContextRecord;
        char Buf[1024] = {};
        int Pos = snprintf(Buf, sizeof(Buf),
            "=== KEVLAR HOST CRASH === (thread %lu)\n"
            "Exception 0x%08lx at RIP=0x%llx\n",
            (unsigned long)GetCurrentThreadId(),
            (unsigned long)Rec->ExceptionCode,
            (unsigned long long)Ctx->Rip);
        HMODULE HMod = nullptr;
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (LPCSTR)Ctx->Rip, &HMod) && HMod && Pos > 0 && Pos < (int)sizeof(Buf)) {
            char ModName[MAX_PATH] = {};
            GetModuleFileNameA(HMod, ModName, MAX_PATH);
            Pos += snprintf(Buf + Pos, sizeof(Buf) - (size_t)Pos, "Module: %s + 0x%llx\n",
                ModName, (unsigned long long)(Ctx->Rip - (uint64_t)HMod));
        }
        if (Pos > 0 && Pos < (int)sizeof(Buf)) {
            Pos += snprintf(Buf + Pos, sizeof(Buf) - (size_t)Pos,
                "RAX=0x%llx RBX=0x%llx RCX=0x%llx RDX=0x%llx\n"
                "RSI=0x%llx RDI=0x%llx RSP=0x%llx RBP=0x%llx\n"
                "R8=0x%llx R9=0x%llx R10=0x%llx R11=0x%llx\n"
                "R12=0x%llx R13=0x%llx R14=0x%llx R15=0x%llx\n",
                (unsigned long long)Ctx->Rax, (unsigned long long)Ctx->Rbx, (unsigned long long)Ctx->Rcx, (unsigned long long)Ctx->Rdx,
                (unsigned long long)Ctx->Rsi, (unsigned long long)Ctx->Rdi, (unsigned long long)Ctx->Rsp, (unsigned long long)Ctx->Rbp,
                (unsigned long long)Ctx->R8,  (unsigned long long)Ctx->R9,  (unsigned long long)Ctx->R10, (unsigned long long)Ctx->R11,
                (unsigned long long)Ctx->R12, (unsigned long long)Ctx->R13, (unsigned long long)Ctx->R14, (unsigned long long)Ctx->R15);
        }
        if (Rec->ExceptionCode == EXCEPTION_ACCESS_VIOLATION && Rec->NumberParameters >= 2 && Pos > 0 && Pos < (int)sizeof(Buf)) {
            Pos += snprintf(Buf + Pos, sizeof(Buf) - (size_t)Pos,
                "Access violation: %s address 0x%llx\n",
                Rec->ExceptionInformation[0] == 0 ? "read" : "write",
                (unsigned long long)Rec->ExceptionInformation[1]);
        }
        if (Pos > 0) WriteStderrRaw(Buf, (size_t)((Pos < (int)sizeof(Buf)) ? Pos : (int)sizeof(Buf) - 1));
        return EXCEPTION_EXECUTE_HANDLER;
    });
    InitExeDir();

    const KevlarCli::ParseResult Cli = KevlarCli::ParseArgs(Argc, Argv);
    if (Cli.Status != KevlarCli::ParseStatus::Run) {
        fflush(nullptr);
        return Cli.ExitCode;
    }
    const std::string DriverPath = Cli.DriverPath;

    if (!KevlarGlobal::ProfileJsonPath.empty()) {
        if (!KevlarTelemetry::LoadProfileJson(KevlarGlobal::ProfileJsonPath)) {
            fprintf(stderr, "Failed to load profile JSON: %s\n", KevlarGlobal::ProfileJsonPath.c_str());
            fflush(nullptr);
            return 1;
        }
    }
    if (!KevlarGlobal::TimingModelJsonPath.empty()) {
        if (!KevlarTelemetry::LoadTimingModelJson(KevlarGlobal::TimingModelJsonPath)) {
            fprintf(stderr, "Failed to load timing model JSON: %s\n", KevlarGlobal::TimingModelJsonPath.c_str());
            fflush(nullptr);
            return 1;
        }
    }
    if (!KevlarGlobal::CiConfigJsonPath.empty()) {
        if (!CiPolicy::LoadConfigJson(KevlarGlobal::CiConfigJsonPath)) {
            fprintf(stderr, "Failed to load CI policy config JSON: %s\n", KevlarGlobal::CiConfigJsonPath.c_str());
            fflush(nullptr);
            return 1;
        }
    }
    if (!KevlarGlobal::ReplayIoctlJsonPath.empty()) {
        std::error_code ReplayEc;
        if (!std::filesystem::is_regular_file(KevlarGlobal::ReplayIoctlJsonPath, ReplayEc)) {
            fprintf(stderr, "Replay IOCTL script not found: %s\n", KevlarGlobal::ReplayIoctlJsonPath.c_str());
            fflush(nullptr);
            return 1;
        }
    }
    if (!KevlarGlobal::CoverageBasePath.empty()) {
        std::error_code CovEc;
        if (!std::filesystem::is_regular_file(KevlarGlobal::CoverageBasePath, CovEc)) {
            fprintf(stderr, "Coverage baseline not found: %s\n", KevlarGlobal::CoverageBasePath.c_str());
            fflush(nullptr);
            return 1;
        }
    }
    if (!KevlarGlobal::CheckTracePath.empty()) {
        std::error_code TrEc;
        if (!std::filesystem::is_regular_file(KevlarGlobal::CheckTracePath, TrEc)) {
            fprintf(stderr, "Trace baseline not found: %s\n", KevlarGlobal::CheckTracePath.c_str());
            fflush(nullptr);
            return 1;
        }
    }

    {
        std::error_code DirEc;
        std::filesystem::create_directories(KevlarGlobal::GetCacheDir(), DirEc);
        std::filesystem::create_directories(KevlarGlobal::GetOutDir(), DirEc);
    }

    auto LogPath = KevlarGlobal::GetOutDir() + "kevlar.log";
    Logger::InitFile(LogPath.c_str());
    atexit(Logger::CloseFile);

    auto ThreadLogDir = KevlarGlobal::GetOutDir() + "threads";
    if (Logger::EnablePerThreadFiles(ThreadLogDir.c_str())) {
        Logger::MarkThreadStart("main");
        Logger::Log("{CYN}Per-thread logging enabled: {WHT}%s{RESET}\n", ThreadLogDir.c_str());
    } else {
        Logger::Log("{YEL}Per-thread logging disabled: failed to initialize thread log folder{RESET}\n");
    }

    DWORD DwMode = 0;
    auto HOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (GetConsoleMode(HOut, &DwMode)) {
        DwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
        SetConsoleMode(HOut, DwMode);
    }

    Logger::Log("{CYN}KEVLAR - Kernel Export Virtualization Layer And Runtime{RESET}\n");

    {
        KevlarTelemetry::BackendTelemetry Bt;
        const auto& ProbeRes = WhpDynLoad::Probe();
        Bt.Requested = KevlarGlobal::RequestedBackend;
        Bt.WhpAvailable = ProbeRes.Available;
        Bt.WhpProbeReason = ProbeRes.Reason;

        WhpDynLoad::BackendMode ReqMode = WhpDynLoad::BackendMode::Auto;
        (void)WhpDynLoad::ParseBackendMode(KevlarGlobal::RequestedBackend.c_str(), ReqMode);
        WhpDynLoad::BackendFlagRequirements Flags{};
        Flags.Diag = UnicornEmu::DiagnosticHooksEnabled;
        Flags.ModReads = UnicornEmu::ModuleReadLoggingEnabled;
        Flags.Trace = !KevlarGlobal::TraceOutPath.empty();
        Flags.CheckTrace = !KevlarGlobal::CheckTracePath.empty();
        Flags.AflBitmap = !KevlarGlobal::AflBitmapPath.empty();
        Flags.CoverageOut = !KevlarGlobal::CoverageOutPath.empty();
        Flags.CoverageBase = !KevlarGlobal::CoverageBasePath.empty();
        Flags.BbRing = KevlarGlobal::BbRingCapacity > 0;
        Flags.MaxInsns = KevlarGlobal::MaxInsns > 0;
        Flags.ProfileKstruct = !KevlarGlobal::ProfileKstructPath.empty();
        Flags.WatchDrvWrites = KevlarGlobal::WatchDrvWrites;
        Flags.Gdb = KevlarGlobal::GdbPort > 0;
        Flags.TimingModel = !KevlarGlobal::TimingModelJsonPath.empty();
        Flags.HasStopRva = KevlarGlobal::HasStopRva;
        Flags.HostStepSimd = KevlarGlobal::HostStepSimdEnabled;
        Flags.ExplicitFastTcg = KevlarGlobal::FastTcgExplicitOn;
        Flags.ExplicitNoFastTcg = KevlarGlobal::FastTcgExplicitOff;
        (void)WhpDynLoad::ParseNestedVirtPolicy(KevlarGlobal::WhpNestedMode.c_str(), Flags.RequestedNested);
        Flags.WatchRvaCount = KevlarGlobal::WatchRvas.size();
        const auto Sel = WhpDynLoad::ResolveBackendSelection(
            ReqMode, Flags, ProbeRes, /*WhpExecutionImplemented=*/true);
        Bt.Active = WhpDynLoad::BackendModeName(Sel.Active);
        Bt.FallbackReason = Sel.FallbackReason;
        Bt.FastTcg = Sel.EnableFastTcg;
        Bt.Switches = Sel.Switches;
        KevlarGlobal::UseWhpBackend = (Sel.Active == WhpDynLoad::BackendMode::Whp);
        KevlarGlobal::WhpAllowFallbackToUnicorn = (ReqMode == WhpDynLoad::BackendMode::Auto);
        if (ReqMode == WhpDynLoad::BackendMode::Auto && Sel.Active == WhpDynLoad::BackendMode::Unicorn) {
            Logger::Log("{YEL}[BACKEND] auto -> unicorn (reason=%s, fast_tcg=%d){RESET}\n",
                Sel.FallbackReason.c_str(), Sel.EnableFastTcg ? 1 : 0);
        }
        KevlarTelemetry::SetBackendInfo(Bt);
    }

    if (Cli.PauseBeforeRun) {
        system("pause");
    }

    symparser::SetCacheDir(KevlarGlobal::GetCacheDir());
    symparser::SetOfflineMode(KevlarGlobal::OfflineMode);
    symparser::SetCustomPdbCacheDir(KevlarGlobal::CustomPdbCacheDir);
    PEFile::SetImportSearchDir(KevlarGlobal::GetImportDir());

    SetPriorityClass(GetCurrentProcess(), HIGH_PRIORITY_CLASS);
    SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_HIGHEST);
    Logger::Log("{GRN}Process priority: HIGH, Thread priority: HIGHEST{RESET}\n");

    if (!KevlarGlobal::OfflineMode) {
        Logger::Log("{GRY}Loading NTDLL Symbol (offline=0)...{RESET}\n");
        symparser::download_symbols(GetHostSystem32FilePath("ntdll.dll").c_str());

        Logger::Log("{GRY}Loading NTOSKRNL Symbol (offline=0)...{RESET}\n");
        symparser::download_symbols(GetHostSystem32FilePath("ntoskrnl.exe").c_str());

        Logger::Log("{GRN}Symbols ready{RESET}\n");
    } else {
        Logger::Log("{GRY}Offline mode: skipping eager symbol preload (offline=1){RESET}\n");
    }

    if (!UnicornEmu::Initialize()) {
        Logger::Log("{RED}Failed to initialize Unicorn engine{RESET}\n");
        return 1;
    }
    KevlarSessionGuard SessionGuard{true};

    Logger::Log("{GRN}Initialized.{RESET}");

    Environment::InitializeSystemModules();
    UnicornEmu::InstallSysModExecHook(UnicornEmu::PrimaryEngine);
    UnicornEmu::RefreshIdtForNtoskrnl();
    ntoskrnl_provider::Initialize();
    ntoskrnl_export::Initialize();

    UnicornEmu::PatchSystemModuleExports();
    if (UnicornEmu::DiagnosticHooksEnabled) {
        UnicornEmu::BuildSysModFuncCache();
    }

    Logger::Log("{CYN}Loading driver module{RESET}\n");

    Logger::Log("{CYN}[ARGS] driver=%s diag=%d{RESET}\n",
        DriverPath.c_str(),
        UnicornEmu::DiagnosticHooksEnabled ? 1 : 0);

    Logger::Log("{GRY}Opening File...{RESET}");

    auto MainModule = PEFile::Open(DriverPath, "MyDriver");
    if (!MainModule) {
        Logger::Log("{RED}Failed to open driver: {WHT}%s{RESET}\n", DriverPath.c_str());
        return 1;
    }
    Logger::Log("{GRN}File opened. {GRY}MappedBase={WHT}0x%llx {GRY}VirtSize={WHT}0x%llx {GRY}EP={WHT}0x%llx{RESET}\n",
        MainModule->GetMappedImageBase(), MainModule->GetVirtualSize(), MainModule->GetEP());

    KevlarHost::PopulateDriverLayoutSpans(MainModule);

    {
        std::string BaseNameStr;
        std::wstring WideSvc;
        KevlarHost::BuildDriverIdentity(DriverPath, BaseNameStr, WideSvc);
        KevlarHost::InitializeVirtualFsAndSeedRegistry(BaseNameStr, WideSvc);
    }

    if (!UnicornEmu::MapDriverImage(MainModule, DRIVER_BASE_UC)) {
        Logger::Log("{RED}Failed to map driver image into Unicorn{RESET}\n");
        return 1;
    }
    Logger::Log("{GRN}Driver mapped. {GRY}Resolving imports.{RESET}\n");

    Logger::Log("{GRY}Resolving Imports...{RESET}");
    MainModule->ResolveImport();
    Logger::Log("{GRN}Imports Resolved.{RESET}\n");

    UnicornEmu::BuildSentinelIat(MainModule, DRIVER_BASE_UC);
    UnicornEmu::ResolveDelayImports(MainModule, DRIVER_BASE_UC);
    if (uint8_t* DrvHostBase = (uint8_t*)UnicornMem::UcToHost(DRIVER_BASE_UC)) {
        const uint64_t AlignedDrvSize = (MainModule->GetVirtualSize() + 0xFFFULL) & ~0xFFFULL;
        UnicornEmu::InitImageLoadConfig(DrvHostBase, DRIVER_BASE_UC, AlignedDrvSize, false);
        for (const auto& Poke : KevlarGlobal::PokeList) {
            if (Poke.Rva > AlignedDrvSize || Poke.Width > AlignedDrvSize - Poke.Rva) {
                Logger::Log("{RED}[POKE] Out-of-bounds RVA 0x%llx (width=%u, image_size=0x%llx){RESET}\n",
                    (unsigned long long)Poke.Rva, (unsigned)Poke.Width, (unsigned long long)AlignedDrvSize);
                fprintf(stderr, "Out-of-bounds --poke RVA 0x%llx (width=%u, image_size=0x%llx)\n",
                    (unsigned long long)Poke.Rva, (unsigned)Poke.Width, (unsigned long long)AlignedDrvSize);
                HashFastpath::LogStats();
    HashFastpath::Reset();
    UnicornEmu::Shutdown();
                Logger::CloseFile();
                return 1;
            }
            memcpy(DrvHostBase + Poke.Rva, &Poke.Value, Poke.Width);
            Logger::Log("{CYN}[POKE] drv+0x%llx = 0x%llx (%u bytes){RESET}\n",
                (unsigned long long)Poke.Rva, (unsigned long long)Poke.Value, (unsigned)Poke.Width);
        }
        UnicornEmu::ApplyPeSectionProtections(UnicornEmu::PrimaryEngine, DRIVER_BASE_UC, AlignedDrvSize, DrvHostBase);
    }

    PopulateKernelStructs();
    SetupDriverLdrEntry(MainModule);

    drvObj.DriverStart = (PVOID)DRIVER_BASE_UC;
    drvObj.DriverSize = (ULONG)MainModule->GetVirtualSize();
    drvObj.DriverInit = (decltype(drvObj.DriverInit))(DRIVER_BASE_UC + MainModule->GetEP());

    {
        uint64_t ExtSize = sizeof(_DRIVER_EXTENSION) + 0x200;
        uint64_t ExtUcAddr = UnicornMem::AllocateVariable(
            UnicornEmu::PrimaryEngine, ExtSize, "DriverExtension");
        auto ExtHost = (_DRIVER_EXTENSION*)UnicornMem::UcToHost(ExtUcAddr);
        memset(ExtHost, 0, ExtSize);
        ExtHost->DriverObject = (_DRIVER_OBJECT*)DRIVER_OBJ_BASE_UC;

        size_t SvcNameOff = sizeof(_DRIVER_EXTENSION);
        SvcNameOff = (SvcNameOff + 0xF) & ~0xFULL;
        size_t SvcBytes = (wcslen(RegistryBuffer) + 1) * sizeof(wchar_t);
        if (SvcNameOff + SvcBytes < ExtSize) {
            memcpy((uint8_t*)ExtHost + SvcNameOff, RegistryBuffer, SvcBytes);
            ExtHost->ServiceKeyName.Buffer = (WCHAR*)(ExtUcAddr + SvcNameOff);
            ExtHost->ServiceKeyName.Length = (USHORT)(wcslen(RegistryBuffer) * sizeof(wchar_t));
            ExtHost->ServiceKeyName.MaximumLength = ExtHost->ServiceKeyName.Length + sizeof(wchar_t);
        }

        drvObj.DriverExtension = (_DRIVER_EXTENSION*)ExtUcAddr;
        Logger::Log("{GRY}DriverExtension at UC {WHT}0x%llx{RESET}\n", ExtUcAddr);
    }

    {
        static const wchar_t* HwDbPath = L"\\REGISTRY\\MACHINE\\HARDWARE\\DESCRIPTION\\System";
        uint64_t HwDbSize = sizeof(UNICODE_STRING) + 0x100;
        uint64_t HwDbUcAddr = UnicornMem::AllocateVariable(
            UnicornEmu::PrimaryEngine, HwDbSize, "HardwareDatabase");
        auto HwDbHost = (UNICODE_STRING*)UnicornMem::UcToHost(HwDbUcAddr);
        memset(HwDbHost, 0, HwDbSize);

        size_t StrOff = sizeof(UNICODE_STRING);
        StrOff = (StrOff + 0xF) & ~0xFULL;
        size_t StrBytes = (wcslen(HwDbPath) + 1) * sizeof(wchar_t);
        memcpy((uint8_t*)HwDbHost + StrOff, HwDbPath, StrBytes);
        HwDbHost->Buffer = (WCHAR*)(HwDbUcAddr + StrOff);
        HwDbHost->Length = (USHORT)(wcslen(HwDbPath) * sizeof(wchar_t));
        HwDbHost->MaximumLength = HwDbHost->Length + sizeof(wchar_t);

        drvObj.HardwareDatabase = (_PRIMITIVE_UNICODE_STRING*)HwDbUcAddr;
    }

    Logger::Log("{CYN}DRIVER_OBJECT: {WHT}Start={GRY}0x%llx {WHT}Size={GRY}0x%x {WHT}Section={GRY}0x%llx {WHT}Init={GRY}0x%llx {WHT}Ext={GRY}0x%llx{RESET}\n",
        (uint64_t)drvObj.DriverStart, drvObj.DriverSize,
        (uint64_t)drvObj.DriverSection, (uint64_t)drvObj.DriverInit,
        (uint64_t)drvObj.DriverExtension);

    UnicornEmu::MapKernelStructs();
    UnicornEmu::MapKuserSharedData();

    for (const auto& EvPath : KevlarGlobal::PrecreateEvents) {
        ObjectDirectoryManager::PrecreateNamedEvent(EvPath, true);
    }
    for (const auto& Sec : KevlarGlobal::PrecreateSections) {
        HANDLE OutH = nullptr;
        NTSTATUS SecSt = SectionHandleManager::CreateSection(
            Sec.Size, nullptr, Sec.NtPath.c_str(), false, 0x08000000u /*SEC_COMMIT*/, nullptr, OutH);
        Logger::Log("{CYN}PrecreateNamedSection: %ls (size=0x%llx) -> status=0x%x handle=%p{RESET}\n",
            Sec.NtPath.c_str(), (unsigned long long)Sec.Size, (uint32_t)SecSt, OutH);
        if (SecSt >= 0 && OutH) {
            SectionHandleManager::FreeHandle(OutH);
        }
    }

    if (KevlarGlobal::UseWhpBackend && !KevlarGlobal::WhpCovOutPath.empty()) {
        std::vector<uint64_t> CovRvas;
        if (!KevlarGlobal::WhpCovNodesPath.empty()) {
            std::vector<uint64_t> FileRvas;
            std::string CovErr;
            if (!KevlarBackend::WhpNodeCoverage::ParseNodeFile(KevlarGlobal::WhpCovNodesPath, FileRvas, CovErr)) {
                Logger::Log("{RED}[WHP-COV] %s{RESET}\n", CovErr.c_str());
                HashFastpath::LogStats();
                HashFastpath::Reset();
                UnicornEmu::Shutdown();
                Logger::CloseFile();
                return 1;
            }
            CovRvas.insert(CovRvas.end(), FileRvas.begin(), FileRvas.end());
        }
        auto* DrvHost = static_cast<uint8_t*>(UnicornMem::UcToHost(DRIVER_BASE_UC));
        const uint64_t DrvVirtSize = MainModule->GetVirtualSize();
        for (const auto& [LoRva, HiRva] : KevlarGlobal::WhpCovRanges) {
            std::vector<uint64_t> RangeRvas;
            if (KevlarBackend::WhpNodeCoverage::DiscoverBasicBlockHeads(DrvHost, DrvVirtSize, LoRva, HiRva, RangeRvas)) {
                CovRvas.insert(CovRvas.end(), RangeRvas.begin(), RangeRvas.end());
            }
        }
        WhpDynLoad::NestedVirtPolicy NestedPolCov = WhpDynLoad::NestedVirtPolicy::Auto;
        WhpDynLoad::ParseNestedVirtPolicy(KevlarGlobal::WhpNestedMode.c_str(), NestedPolCov);
        const bool DeferToNptSplit =
            (NestedPolCov != WhpDynLoad::NestedVirtPolicy::Off) &&
            WhpDynLoad::Probe().SupportsNestedSvm &&
            WhpDynLoad::Probe().SupportsNpt1Gb;
        KevlarBackend::WhpNodeCoverage::Instance().ArmNodes(
            DRIVER_BASE_UC, DrvHost, DrvVirtSize, CovRvas, nullptr, DeferToNptSplit);
        const auto CovSt = KevlarBackend::WhpNodeCoverage::Instance().GetStats();
        Logger::Log("{CYN}[WHP-COV] Armed %zu nodes across %zu pristine forked pages (npt_split=%d){RESET}\n",
            CovSt.ArmedNodes, CovSt.PristineForkedPages, DeferToNptSplit ? 1 : 0);
    }

    if (KevlarGlobal::UseWhpBackend && !KevlarGlobal::WatchRvas.empty()) {
        ExecTrace::InitWatchRvas(KevlarGlobal::WatchRvas);
    }

    if (KevlarGlobal::UseWhpBackend) {
        KevlarBackend::InsnTrapPolicy TrapPolicy = KevlarBackend::InsnTrapPolicy::Auto;
        KevlarBackend::ParseInsnTrapPolicy(KevlarGlobal::WhpInsnTrapsMode.c_str(), TrapPolicy);
        WhpDynLoad::NestedVirtPolicy NestedPol = WhpDynLoad::NestedVirtPolicy::Auto;
        WhpDynLoad::ParseNestedVirtPolicy(KevlarGlobal::WhpNestedMode.c_str(), NestedPol);
        const bool NestedSvmWillBeActive =
            (NestedPol != WhpDynLoad::NestedVirtPolicy::Off) && WhpDynLoad::Probe().SupportsNestedSvm;
        if (TrapPolicy == KevlarBackend::InsnTrapPolicy::Auto && NestedSvmWillBeActive) {
            Logger::Log("{CYN}[WHP-TRAP] Nested SVM active: hardware MSR/CR3/INVLPG interception enabled; skipped 0xCC patching{RESET}\n");
        } else {
            auto* DrvHost = static_cast<uint8_t*>(UnicornMem::UcToHost(DRIVER_BASE_UC));
            const uint64_t DrvVirtSize = MainModule->GetVirtualSize();
            KevlarBackend::ImageIntegrityReport IntegrityReport{};
            KevlarBackend::WhpInsnTraps::Instance().ArmDriverImage(
                DRIVER_BASE_UC, DrvHost, DrvVirtSize, nullptr, TrapPolicy, &IntegrityReport);
            if (const size_t TrapCnt = KevlarBackend::WhpInsnTraps::Instance().ArmedCount(); TrapCnt > 0) {
                Logger::Log("{CYN}[WHP-TRAP] Armed %zu RDMSR/WRMSR/CR3/INVLPG trap sites (policy=%s){RESET}\n",
                    TrapCnt, KevlarBackend::InsnTrapPolicyName(TrapPolicy));
            } else if (TrapPolicy == KevlarBackend::InsnTrapPolicy::Auto && IntegrityReport.IntegritySensitive) {
                Logger::Log("{CYN}[WHP-TRAP] Integrity-safe mode: skipped 0xCC patching (%s, max_exec_entropy=%.2f, exec_bytes=%.2f MiB); using native WHP intercepts (override: --whp-insn-traps on){RESET}\n",
                    IntegrityReport.Reason.c_str(), IntegrityReport.MaxExecEntropy,
                    static_cast<double>(IntegrityReport.TotalExecBytes) / (1024.0 * 1024.0));
            } else if (TrapPolicy == KevlarBackend::InsnTrapPolicy::Off) {
                Logger::Log("{CYN}[WHP-TRAP] Instruction traps disabled (--whp-insn-traps off); using native WHP intercepts{RESET}\n");
            }
        }
    }

    UnicornEmu::InstallWatchpoints(UnicornEmu::PrimaryEngine);
    if (!EdgeCoverage::Initialize(KevlarGlobal::AflBitmapPath, KevlarGlobal::CoverageOutPath, KevlarGlobal::CoverageBasePath)) {
        Logger::Log("{RED}[COV] Failed to initialize edge coverage{RESET}\n");
        HashFastpath::LogStats();
    HashFastpath::Reset();
    UnicornEmu::Shutdown();
        Logger::CloseFile();
        return 1;
    }
    if (!ExecTrace::Initialize(KevlarGlobal::TraceOutPath, KevlarGlobal::CheckTracePath)) {
        Logger::Log("{RED}[TRACE] Failed to initialize execution trace{RESET}\n");
        HashFastpath::LogStats();
    HashFastpath::Reset();
    UnicornEmu::Shutdown();
        Logger::CloseFile();
        return 1;
    }
    if (KevlarGlobal::WatchDrvWrites) {
        KevlarSnapshot::EnableDrvWriteWatch(KevlarGlobal::WatchDrvLoRva, KevlarGlobal::WatchDrvHiRva);
    }

    KevlarHost::LogPsLoadedModuleList();

    const uint64_t DriverBase = DRIVER_BASE_UC;
    KevlarTelemetry::SetDriverMeta(DriverPath, DriverBase, MainModule->GetEP());

    LARGE_INTEGER RunFreq, RunStart;
    QueryPerformanceFrequency(&RunFreq);
    QueryPerformanceCounter(&RunStart);

    struct WatchdogCtx {
        std::atomic<bool> Active{true};
        HANDLE StopEvent = nullptr;
    };
    WatchdogCtx WdCtx;
    HANDLE WatchdogThread = nullptr;
    if (KevlarGlobal::MaxSeconds > 0) {
        WdCtx.StopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        WatchdogThread = CreateThread(nullptr, 0, [](LPVOID Param) -> DWORD {
            auto* Ctx = (WatchdogCtx*)Param;
            LARGE_INTEGER F, S, N;
            QueryPerformanceFrequency(&F);
            QueryPerformanceCounter(&S);
            int64_t PauseBase = GetTotalHostPauseQpcTicks();
            while (Ctx->Active.load(std::memory_order_acquire)) {
                if (Ctx->StopEvent && WaitForSingleObject(Ctx->StopEvent, 100) == WAIT_OBJECT_0)
                    break;
                if (!Ctx->StopEvent) Sleep(100);
                if (!Ctx->Active.load(std::memory_order_acquire)) break;
                QueryPerformanceCounter(&N);
                int64_t PauseDelta = GetTotalHostPauseQpcTicks() - PauseBase;
                if (PauseDelta < 0) PauseDelta = 0;
                int64_t ActiveQpc = (N.QuadPart - S.QuadPart) - PauseDelta;
                if (ActiveQpc < 0) ActiveQpc = 0;
                double E = (double)ActiveQpc / (double)F.QuadPart;
                if (E >= (double)KevlarGlobal::MaxSeconds) {
                    KevlarGlobal::StopRequested = true;
                    KevlarGlobal::SetStopReason("max_seconds");
                    {
                        std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                        for (auto& [Id, ThCtx] : UnicornThread::ThreadMap) {
                            if (ThCtx && ThCtx->Running && ThCtx->Engine) uc_emu_stop(ThCtx->Engine);
                        }
                    }
                    UnicornEmu::StopAllActiveTransientEngines();
                    KevlarBackend::CancelAllActiveWhpBackends();
                    if (UnicornEmu::PrimaryEngine) uc_emu_stop(UnicornEmu::PrimaryEngine);
                    for (int WaitIdx = 0; WaitIdx < 20 && Ctx->Active.load(std::memory_order_acquire); ++WaitIdx) {
                        if (Ctx->StopEvent && WaitForSingleObject(Ctx->StopEvent, 10) == WAIT_OBJECT_0)
                            break;
                        if (!Ctx->StopEvent) Sleep(10);
                    }
                    if (Ctx->Active.load(std::memory_order_acquire)) {
                        KevlarBackend::CancelAllActiveWhpBackends();
                        if (UnicornEmu::PrimaryEngine) uc_emu_stop(UnicornEmu::PrimaryEngine);
                    }
                    break;
                }
            }
            return 0;
        }, &WdCtx, 0, nullptr);
    }

    if (!KevlarGlobal::SaveSnapshotOnSymlinkDir.empty()) {
        KevlarGlobal::OnSymlinkSnapshotFn = []() {
            static std::atomic<bool> SavedOnce{false};
            if (!SavedOnce.exchange(true) && !KevlarGlobal::SaveSnapshotOnSymlinkDir.empty()) {
                Logger::Log("{CYN}[SNAPSHOT] Saving pre-teardown live snapshot on IoCreateSymbolicLink -> %s{RESET}\n",
                    KevlarGlobal::SaveSnapshotOnSymlinkDir.c_str());
                KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
                KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
                if (!KevlarSnapshot::SaveSnapshot(UnicornEmu::PrimaryEngine, KevlarGlobal::SaveSnapshotOnSymlinkDir, false)) {
                    Logger::Log("{RED}[SNAPSHOT] Failed to save live snapshot to %s{RESET}\n",
                        KevlarGlobal::SaveSnapshotOnSymlinkDir.c_str());
                }
            }
        };
    }

    bool HardError = false;
    bool Result = false;
    if (!KevlarGlobal::LoadSnapshotDir.empty()) {
        uint64_t RestoredRip = 0;
        Result = KevlarSnapshot::LoadSnapshot(UnicornEmu::PrimaryEngine, KevlarGlobal::LoadSnapshotDir, &RestoredRip);
        if (!Result) {
            KevlarGlobal::SetStopReason("snapshot_load_failed");
            HardError = true;
        } else {
            if (KevlarGlobal::UseWhpBackend) {
                KevlarBackend::InsnTrapPolicy TrapPolicy = KevlarBackend::InsnTrapPolicy::Auto;
                KevlarBackend::ParseInsnTrapPolicy(KevlarGlobal::WhpInsnTrapsMode.c_str(), TrapPolicy);
                WhpDynLoad::NestedVirtPolicy NestedPol = WhpDynLoad::NestedVirtPolicy::Auto;
                WhpDynLoad::ParseNestedVirtPolicy(KevlarGlobal::WhpNestedMode.c_str(), NestedPol);
                const bool NestedSvmWillBeActive =
                    (NestedPol != WhpDynLoad::NestedVirtPolicy::Off) && WhpDynLoad::Probe().SupportsNestedSvm;
                if (TrapPolicy == KevlarBackend::InsnTrapPolicy::Auto && NestedSvmWillBeActive) {
                    Logger::Log("{CYN}[WHP-TRAP] Nested SVM active: hardware MSR/CR3/INVLPG interception enabled; skipped 0xCC patching{RESET}\n");
                } else {
                    auto* DrvHost = static_cast<uint8_t*>(UnicornMem::UcToHost(DRIVER_BASE_UC));
                    KevlarBackend::ImageIntegrityReport IntegrityReport{};
                    KevlarBackend::WhpInsnTraps::Instance().ArmDriverImage(
                        DRIVER_BASE_UC, DrvHost, MainModule->GetVirtualSize(), nullptr, TrapPolicy, &IntegrityReport);
                    if (const size_t TrapCnt = KevlarBackend::WhpInsnTraps::Instance().ArmedCount(); TrapCnt > 0) {
                        Logger::Log("{CYN}[WHP-TRAP] Armed %zu RDMSR/WRMSR/CR3/INVLPG trap sites (policy=%s){RESET}\n",
                            TrapCnt, KevlarBackend::InsnTrapPolicyName(TrapPolicy));
                    } else if (TrapPolicy == KevlarBackend::InsnTrapPolicy::Auto && IntegrityReport.IntegritySensitive) {
                        Logger::Log("{CYN}[WHP-TRAP] Integrity-safe mode: skipped 0xCC patching (%s, max_exec_entropy=%.2f, exec_bytes=%.2f MiB); using native WHP intercepts (override: --whp-insn-traps on){RESET}\n",
                            IntegrityReport.Reason.c_str(), IntegrityReport.MaxExecEntropy,
                            static_cast<double>(IntegrityReport.TotalExecBytes) / (1024.0 * 1024.0));
                    } else if (TrapPolicy == KevlarBackend::InsnTrapPolicy::Off) {
                        Logger::Log("{CYN}[WHP-TRAP] Instruction traps disabled (--whp-insn-traps off); using native WHP intercepts{RESET}\n");
                    }
                }
            }
            if (KevlarGlobal::WatchDrvWrites) {
                KevlarSnapshot::EnableDrvWriteWatch(KevlarGlobal::WatchDrvLoRva, KevlarGlobal::WatchDrvHiRva);
            }
            if (KevlarGlobal::ResumeSnapshot) {
                HashFastpath::ScanAndInstall(UnicornEmu::PrimaryEngine, DRIVER_BASE_UC, MainModule->GetVirtualSize());
                if (KevlarGlobal::FastTcgMode) {
                    UnicornEmu::ScanAndHookFastTcgPrivilegedSites(UnicornEmu::PrimaryEngine, DRIVER_BASE_UC, MainModule->GetVirtualSize());
                }
                KevlarGlobal::SetStopReason("completed");
                Result = UnicornEmu::ResumeEmulationFromSnapshot(UnicornEmu::PrimaryEngine, RestoredRip);
            } else {
                KevlarGlobal::SetStopReason("snapshot_loaded");
            }
        }
    } else {
        HashFastpath::ScanAndInstall(UnicornEmu::PrimaryEngine, DRIVER_BASE_UC, MainModule->GetVirtualSize());
        Logger::Log("{CYN}Starting DriverEntry at RVA {WHT}0x%llx{RESET}\n", MainModule->GetEP());
        Result = UnicornEmu::StartEmulation(UnicornEmu::PrimaryEngine, DRIVER_BASE_UC + MainModule->GetEP());
    }

    if (Result)
        Logger::Log("{GRN}DriverEntry / snapshot stage completed successfully{RESET}\n");
    else
        Logger::Log("{RED}DriverEntry stopped (reason=%s){RESET}\n", KevlarGlobal::GetStopReason().c_str());

    bool EntryDone = false;
    uint64_t EntryStatus = 0;
    KevlarTelemetry::GetDriverEntryResult(EntryDone, EntryStatus);
    if (KevlarGlobal::LoadSnapshotDir.empty()) {
        const bool EntrySucceeded =
            EntryDone &&
            (uint32_t)EntryStatus < 0x80000000u &&
            !KevlarGlobal::StopRequested;
        IoDispatchDriverReinitializationRoutines(EntrySucceeded);
    }

    {
        LARGE_INTEGER EntryEnd{};
        QueryPerformanceCounter(&EntryEnd);
        int64_t EntryPause = GetTotalHostPauseQpcTicks();
        if (EntryPause < 0) EntryPause = 0;
        int64_t ActiveEntryQpc = (EntryEnd.QuadPart - RunStart.QuadPart) - EntryPause;
        if (ActiveEntryQpc < 0) ActiveEntryQpc = 0;
        KevlarTelemetry::SetDriverEntryElapsedSeconds((double)ActiveEntryQpc / (double)RunFreq.QuadPart);
    }

    if ((KevlarGlobal::LoadSnapshotDir.empty() || KevlarGlobal::ResumeSnapshot) && !KevlarGlobal::StopRequested) {
        Logger::Log("{MAG}Waiting for spawned threads...{RESET}\n");
        LARGE_INTEGER WaitStart;
        QueryPerformanceCounter(&WaitStart);
        const int64_t WaitPauseBase = GetTotalHostPauseQpcTicks();
        LARGE_INTEGER WaitFreq;
        QueryPerformanceFrequency(&WaitFreq);
        double MaxWaitSeconds = (KevlarGlobal::MaxSeconds > 0) ? (double)KevlarGlobal::MaxSeconds : 3600.0;
        if (KevlarGlobal::BatchMode && MaxWaitSeconds > 3.0) {
            MaxWaitSeconds = 3.0;
        }
        int LastReportSec = 0;
        bool EverHadThreads = false;
        int IdleCycles = 0;

        while (!KevlarGlobal::StopRequested) {
            bool AnyRunning = false;
            int TotalThreads = 0;
            int RunningThreads = 0;
            {
                std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                TotalThreads = (int)UnicornThread::ThreadByIdMap.size();
                if (TotalThreads > 0) EverHadThreads = true;
                for (auto& [Id, Ctx] : UnicornThread::ThreadByIdMap) {
                    if (!Ctx) continue;
                    if (Ctx->Running && Ctx->HostThread && WaitForSingleObject(Ctx->HostThread, 0) == WAIT_OBJECT_0) {
                        Ctx->Running = false;
                        Ctx->Finished.store(true, std::memory_order_release);
                    }
                    if (Ctx->Running && !Ctx->Finished.load(std::memory_order_acquire)) {
                        RunningThreads++;
                        AnyRunning = true;
                    }
                }
            }
            if (HasActiveKernelWorkItems()) {
                EverHadThreads = true;
                AnyRunning = true;
                RunningThreads++;
            }

            if (AnyRunning) {
                EverHadThreads = true;
                IdleCycles = 0;
            }

            LARGE_INTEGER Now;
            QueryPerformanceCounter(&Now);
            int64_t WaitPauseDelta = GetTotalHostPauseQpcTicks() - WaitPauseBase;
            if (WaitPauseDelta < 0) WaitPauseDelta = 0;
            int64_t ActiveWaitQpc = (Now.QuadPart - WaitStart.QuadPart) - WaitPauseDelta;
            if (ActiveWaitQpc < 0) ActiveWaitQpc = 0;
            double Elapsed = (double)ActiveWaitQpc / (double)WaitFreq.QuadPart;
            int ElapsedSec = (int)Elapsed;

            if (ElapsedSec >= LastReportSec + 10) {
                LastReportSec = ElapsedSec;
                Logger::Log("{GRY}[ALIVE %.0fs] threads: %d total, %d running%s{RESET}\n",
                    Elapsed, TotalThreads, RunningThreads,
                    EverHadThreads ? "" : " (waiting for first thread)");
            }

            if (EverHadThreads && !AnyRunning) {
                IdleCycles++;
                if (IdleCycles >= (KevlarGlobal::BatchMode ? 1 : 10)) {
                    Logger::Log("{CYN}All spawned threads finished after %.2fs{RESET}\n", Elapsed);
                    break;
                }
            }

            if (!EverHadThreads && !AnyRunning && !KeHasActiveVirtualTimers() && !KeHasQueuedOrRunningDpcs()) {
                Logger::Log("{CYN}No worker threads, timers, or DPCs active; finishing wait loop{RESET}\n");
                break;
            }

            if (!EverHadThreads && Elapsed >= (KevlarGlobal::BatchMode ? 0.05 : 0.3)) {
                Logger::Log("{CYN}No worker threads spawned; finishing wait loop{RESET}\n");
                break;
            }

            if (!IsHostPauseActive() && !GdbStub::IsPaused() && Elapsed >= MaxWaitSeconds) {
                Logger::Log("{YEL}Thread wait timeout reached (%.0fs){RESET}\n", Elapsed);
                break;
            }

            Sleep(50);
            if (!IsHostPauseActive() && !GdbStub::IsPaused() && KeHasActiveVirtualTimers()) {
                AdvanceVirtualSleep100Ns(50LL * 10000LL);
            }
        }
    }

    if (!KevlarGlobal::SaveSnapshotDir.empty()) {
        KevlarGlobal::StopRequested = true;
        {
            std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
            for (auto& [Id, Ctx] : UnicornThread::ThreadMap) {
                if (Ctx && Ctx->Running && Ctx->Engine) uc_emu_stop(Ctx->Engine);
            }
        }
        for (int WaitIdx = 0; WaitIdx < 40; ++WaitIdx) {
            bool AnyRunning = false;
            {
                std::lock_guard<std::mutex> Lock(UnicornThread::ThreadLock);
                for (auto& [Id, Ctx] : UnicornThread::ThreadMap) {
                    if (Ctx && Ctx->Running) {
                        AnyRunning = true;
                        break;
                    }
                }
            }
            if (!AnyRunning) break;
            Sleep(50);
        }
        if (!KevlarGlobal::WhpCovOutPath.empty()) {
            KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
        }
        KevlarBackend::WhpInsnTraps::Instance().RestoreAll();
        if (!KevlarSnapshot::SaveSnapshot(UnicornEmu::PrimaryEngine, KevlarGlobal::SaveSnapshotDir)) {
            Logger::Log("{RED}[SNAPSHOT] Failed to save snapshot to %s{RESET}\n", KevlarGlobal::SaveSnapshotDir.c_str());
            HardError = true;
        }
    }

    if (!HardError && !KevlarGlobal::ReplayIoctlJsonPath.empty()) {
        if (!KevlarSnapshot::ReplayIoctlScript(UnicornEmu::PrimaryEngine, KevlarGlobal::ReplayIoctlJsonPath)) {
            Logger::Log("{RED}[REPLAY] Script failed: %s{RESET}\n", KevlarGlobal::ReplayIoctlJsonPath.c_str());
            KevlarGlobal::SetStopReason("replay_failed");
            HardError = true;
        }
    }

    h_KeFlushQueuedDpcs();
    DrainKernelWorkItems(1000);

    {
        auto* DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC);
        uint64_t UnloadFn = DrvObjHost ? (uint64_t)DrvObjHost->DriverUnload : (uint64_t)drvObj.DriverUnload;
        KevlarTelemetry::SetDriverUnloadAddr(UnloadFn);
        bool FinalEntryDone = false;
        uint64_t FinalEntryStatus = 0;
        KevlarTelemetry::GetDriverEntryResult(FinalEntryDone, FinalEntryStatus);
        const bool EntryReadyForUnload =
            !KevlarGlobal::LoadSnapshotDir.empty() ||
            (FinalEntryDone && (uint32_t)FinalEntryStatus < 0x80000000u);
        if (!HardError &&
            KevlarGlobal::TestDriverUnload &&
            !KevlarTelemetry::IsDriverUnloadExecuted() &&
            EntryReadyForUnload) {
            KevlarGlobal::StopRequested = false;
            IoDispatchRegisteredShutdownNotifications();
            bool FltUnloaded = FltTriggerFilterUnload(1u);
            if (UnloadFn != 0) {
                Logger::Log("{CYN}Executing DriverObject->DriverUnload at 0x%llx...{RESET}\n", UnloadFn);
                if (UnicornEmu::InvokeGuestFunction(UnloadFn, DRIVER_OBJ_BASE_UC, 0, 0, 0, 1, nullptr, 0 /*PASSIVE_LEVEL*/)) {
                    KevlarTelemetry::SetDriverUnloadInfo(UnloadFn, true);
                    KevlarTelemetry::RecordCallback("DriverUnload", UnloadFn, 0, "executed");
                    Logger::Log("{GRN}DriverObject->DriverUnload completed{RESET}\n");
                }
            } else if (FltUnloaded) {
                KevlarTelemetry::SetDriverUnloadInfo(UnloadFn, true);
            }
            h_KeFlushQueuedDpcs();
            DrainKernelWorkItems(1000);
        }
    }

    WdCtx.Active.store(false, std::memory_order_release);
    if (WdCtx.StopEvent) SetEvent(WdCtx.StopEvent);
    if (WatchdogThread) {
        WaitForSingleObject(WatchdogThread, 1000);
        CloseHandle(WatchdogThread);
        WatchdogThread = nullptr;
    }
    if (WdCtx.StopEvent) {
        CloseHandle(WdCtx.StopEvent);
        WdCtx.StopEvent = nullptr;
    }

    {
        bool TraceDiverged = false;
        if (!ExecTrace::Finalize(TraceDiverged)) {
            Logger::Log("{RED}[TRACE] Failed to finalize execution trace{RESET}\n");
            HardError = true;
        }
        if (TraceDiverged) {
            KevlarGlobal::SetStopReason("trace_divergence");
            HardError = true;
        }
        EdgeCoverage::Stats CovStats{};
        if (!EdgeCoverage::Finalize(CovStats)) {
            Logger::Log("{RED}[COV] Failed to finalize edge coverage{RESET}\n");
            HardError = true;
        }
        if (!KevlarGlobal::WhpCovOutPath.empty()) {
            KevlarBackend::WhpNodeCoverage::Instance().RestoreAllUnpatched();
            if (!KevlarBackend::WhpNodeCoverage::Instance().WriteReportJson(KevlarGlobal::WhpCovOutPath)) {
                Logger::Log("{RED}[WHP-COV] Failed to write coverage JSON: %s{RESET}\n", KevlarGlobal::WhpCovOutPath.c_str());
                HardError = true;
            }
            KevlarBackend::WhpNodeCoverage::Instance().Reset();
        }
        KevlarBackend::WhpInsnTraps::Instance().Reset();
    }

    const std::string FinalStopReason = KevlarGlobal::GetStopReason();
    LARGE_INTEGER RunEnd;
    QueryPerformanceCounter(&RunEnd);
    const double RunElapsed = (double)(RunEnd.QuadPart - RunStart.QuadPart) / (double)RunFreq.QuadPart;
    KevlarTelemetry::SetRunOutcome(RunElapsed, FinalStopReason);

    if (!KevlarGlobal::SummaryJsonPath.empty()) {
        auto DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC);
        std::array<uint64_t, 28> MajorFns{};
        for (size_t I = 0; I < 28; I++) {
            MajorFns[I] = DrvObjHost
                ? (uint64_t)DrvObjHost->MajorFunction[I]
                : (uint64_t)drvObj.MajorFunction[I];
        }
        KevlarTelemetry::SetMajorFunctions(MajorFns);
        if (!KevlarTelemetry::WriteSummaryJson(KevlarGlobal::SummaryJsonPath)) {
            Logger::Log("{RED}Failed to write summary JSON: %s{RESET}\n", KevlarGlobal::SummaryJsonPath.c_str());
            HardError = true;
        }
    }
    if (!KevlarGlobal::ProfileKstructPath.empty()) {
        if (!KevlarTelemetry::WriteKstructProfileJson(KevlarGlobal::ProfileKstructPath)) {
            Logger::Log("{RED}Failed to write kstruct profile JSON: %s{RESET}\n", KevlarGlobal::ProfileKstructPath.c_str());
            HardError = true;
        }
    }
    if (!KevlarGlobal::DumpSysinfoPath.empty()) {
        std::vector<KevlarTelemetry::SysinfoModuleRecord> Mods;
        Mods.reserve(UnicornEmu::MappedSysMods.size());
        for (const auto& M : UnicornEmu::MappedSysMods) {
            Mods.push_back({ M.Name, M.UcBase, M.Size });
        }
        if (!KevlarTelemetry::WriteSysinfoDumpJson(
                KevlarGlobal::DumpSysinfoPath,
                Mods,
                Environment::environment_module.size())) {
            Logger::Log("{RED}Failed to write sysinfo dump JSON: %s{RESET}\n", KevlarGlobal::DumpSysinfoPath.c_str());
            HardError = true;
        }
    }

    GdbStub::Shutdown(0);

    const bool CleanStop = (FinalStopReason == "completed" ||
                            FinalStopReason == "snapshot_loaded" ||
                            FinalStopReason == "max_seconds" ||
                            FinalStopReason == "max_insns" ||
                            FinalStopReason == "gdb_kill");
    const int ExitCode = (!HardError && CleanStop) ? 0 : 1;

    if (!KevlarGlobal::BatchMode) {
        Logger::Log("{GRN}Done. Press any key to exit.{RESET}\n");
        system("pause");
    } else {
        Logger::Log("{GRN}[BATCH] Done (stop_reason=%s, elapsed=%.2fs, exit=%d){RESET}\n",
            FinalStopReason.c_str(), KevlarTelemetry::GetElapsedSeconds(), ExitCode);
    }

    SessionGuard.Active = false;
    HashFastpath::LogStats();
    HashFastpath::Reset();
    UnicornEmu::Shutdown();
    UnicornEmu::CloseModReadLog();
    Logger::MarkThreadEnd("main");
    Logger::CloseFile();
    fflush(nullptr);
    return ExitCode;
}
