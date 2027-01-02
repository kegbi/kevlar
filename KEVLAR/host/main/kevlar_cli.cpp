#include "host/main/kevlar_cli.h"

#include "core/exec/unicorn_engine.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_dynload.h"
#include "core/exec/whp_insn_traps.h"
#include "host/config/config.h"

#include <cctype>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <limits>
#include <string>
#include <windows.h>

namespace KevlarCli {

namespace {

bool ParseStrictU64(const char* Str, uint64_t& Out, bool AllowHex) {
    if (!Str || Str[0] == '\0') return false;
    if (std::isspace((unsigned char)Str[0]) || Str[0] == '-' || Str[0] == '+') return false;

    int Base = 10;
    const char* Digits = Str;
    if (AllowHex && Str[0] == '0' && (Str[1] == 'x' || Str[1] == 'X')) {
        Base = 16;
        Digits = Str + 2;
        if (Digits[0] == '\0') return false;
        for (const char* P = Digits; *P != '\0'; ++P) {
            if (!std::isxdigit((unsigned char)*P)) return false;
        }
    } else {
        for (const char* P = Digits; *P != '\0'; ++P) {
            if (!std::isdigit((unsigned char)*P)) return false;
        }
    }

    errno = 0;
    char* EndPtr = nullptr;
    unsigned long long Val = std::strtoull(Str, &EndPtr, Base);
    if (errno == ERANGE || EndPtr == Str || EndPtr == nullptr || *EndPtr != '\0') {
        return false;
    }
    Out = (uint64_t)Val;
    return true;
}

bool ParseBoundedU64(const char* Opt, const char* Raw, uint64_t MinVal, uint64_t MaxVal, uint64_t& Out) {
    if (!ParseStrictU64(Raw, Out, false) || Out < MinVal || Out > MaxVal) {
        fprintf(stderr, "Invalid value for %s: '%s' (expected integer in [%llu, %llu])\n",
            Opt, Raw ? Raw : "", (unsigned long long)MinVal, (unsigned long long)MaxVal);
        return false;
    }
    return true;
}

bool RequireValue(const std::string& Arg, int& Index, int Argc, char* Argv[], const char*& OutVal, ParseResult& Res) {
    if (Index + 1 >= Argc) {
        fprintf(stderr, "Missing argument for %s\n", Arg.c_str());
        Res.Status = ParseStatus::ExitError;
        Res.ExitCode = 1;
        return false;
    }
    OutVal = Argv[++Index];
    return true;
}

bool ParseWatchRange(const char* Raw, uint64_t& OutLo, uint64_t& OutHi) {
    if (!Raw || Raw[0] == '\0') return false;
    std::string S(Raw);
    size_t Colon = S.find(':');
    if (Colon == std::string::npos || S.find(':', Colon + 1) != std::string::npos) return false;
    std::string LoStr = S.substr(0, Colon);
    std::string HiStr = S.substr(Colon + 1);
    uint64_t Lo = 0, Hi = 0;
    if (!ParseStrictU64(LoStr.c_str(), Lo, true) || !ParseStrictU64(HiStr.c_str(), Hi, true)) return false;
    if (Hi <= Lo) return false;
    OutLo = Lo;
    OutHi = Hi;
    return true;
}

bool ParsePokeSpec(const char* Raw, KevlarGlobal::PokeSpec& Out) {
    if (!Raw || Raw[0] == '\0') return false;
    std::string S(Raw);
    size_t Eq = S.find('=');
    if (Eq == std::string::npos || Eq == 0 || S.find('=', Eq + 1) != std::string::npos) return false;
    std::string RvaStr = S.substr(0, Eq);
    std::string ValPart = S.substr(Eq + 1);
    if (ValPart.empty()) return false;

    uint8_t Width = 8;
    size_t Colon = ValPart.find(':');
    if (Colon != std::string::npos) {
        if (ValPart.find(':', Colon + 1) != std::string::npos) return false;
        std::string WidthStr = ValPart.substr(Colon + 1);
        ValPart = ValPart.substr(0, Colon);
        uint64_t W = 0;
        if (!ParseStrictU64(WidthStr.c_str(), W, false) || (W != 1 && W != 2 && W != 4 && W != 8)) return false;
        Width = (uint8_t)W;
    }
    uint64_t Rva = 0, Val = 0;
    if (!ParseStrictU64(RvaStr.c_str(), Rva, true) || !ParseStrictU64(ValPart.c_str(), Val, true)) return false;
    if (Width == 1 && Val > 0xFFULL) return false;
    if (Width == 2 && Val > 0xFFFFULL) return false;
    if (Width == 4 && Val > 0xFFFFFFFFULL) return false;
    Out.Rva = Rva;
    Out.Value = Val;
    Out.Width = Width;
    return true;
}

} // namespace

void PrintVersion() {
    fprintf(stdout, "KEVLAR 1.0.0\n");
}

void PrintUsage(const char* Exe) {
    fprintf(stdout, "Usage: %s <driver.sys> [options]\n", Exe ? Exe : "KEVLAR.exe");
    fprintf(stdout, "Options:\n");
    fprintf(stdout, "  --help, -h                        Show this help text and exit\n");
    fprintf(stdout, "  --version                         Print version string and exit\n");
    fprintf(stdout, "  --batch                           Run non-interactively without pausing on exit\n");
    fprintf(stdout, "  --diag                            Enable diagnostic hooks (slow)\n");
    fprintf(stdout, "  --no-seh                          Disable SEH dispatch\n");
    fprintf(stdout, "  --modreads                        Enable module read logging (<out-dir>\\modreads.tsv)\n");
    fprintf(stdout, "  --intel                           Enable Intel CPU spoof\n");
    fprintf(stdout, "  --watch-drv-writes <lo>:<hi>      Watch driver state writes in hex/dec RVA range (hi > lo)\n");
    fprintf(stdout, "  --offline                         Never download PDBs from network (default)\n");
    fprintf(stdout, "  --download-symbols                Opt in to downloading missing PDBs from Microsoft symbol servers\n");
    fprintf(stdout, "  --no-tpm                          Emulate a non-TPM host (TBS_E_TPM_NOT_FOUND, clears TPM VReg)\n");
    fprintf(stdout, "  --pdb-cache <dir>                 Custom local PDB cache directory\n");
    fprintf(stdout, "  --cpus <N>                        Override virtual logical CPU count (1..64)\n");
    fprintf(stdout, "  --max-seconds <N>                 Bound emulation wall time in seconds (0..86400)\n");
    fprintf(stdout, "  --max-insns <N>                   Bound executed instructions (uint64)\n");
    fprintf(stdout, "  --out-dir <dir>                   Output directory for logs, threads, and VFS/VReg\n");
    fprintf(stdout, "  --summary-json <path>             Write JSON telemetry summary\n");
    fprintf(stdout, "  --json-report <path>              Alias for --summary-json\n");
    fprintf(stdout, "  --host-proc-name <name>           Synthetic host process name (default: client_app.exe)\n");
    fprintf(stdout, "  --host-proc-path <path>           Synthetic host process NT path\n");
    fprintf(stdout, "  --profile <path>                  Apply hardware/CPUID/SMBIOS JSON profile\n");
    fprintf(stdout, "  --ci-config <path>                Apply Code Integrity (CiValidateFileObject) policy/cert JSON config\n");
    fprintf(stdout, "  --timing-model <path>             Apply calibrated CPUID/RDTSC timing model JSON\n");
    fprintf(stdout, "  --profile-kstruct <path>          Record KPCR/ETHREAD/EPROCESS/IDT/KUSD accesses to JSON\n");
    fprintf(stdout, "  --dump-sysinfo <path>             Write mapped system module bases and loader list to JSON\n");
    fprintf(stdout, "  --save-snapshot <dir>             Save Unicorn memory/register/VFS snapshot\n");
    fprintf(stdout, "  --save-snapshot-on-symlink <dir>  Save live snapshot upon IoCreateSymbolicLink\n");
    fprintf(stdout, "  --load-snapshot <dir>             Restore snapshot instead of running DriverEntry\n");
    fprintf(stdout, "  --resume-snapshot                 Continue DriverEntry execution after --load-snapshot\n");
    fprintf(stdout, "  --bb-ring <N>                     Record trailing N basic blocks in summary JSON (0..1000000)\n");
    fprintf(stdout, "  --replay-ioctl <json>             Dispatch scripted CREATE/IOCTL/CLOSE IRPs\n");
    fprintf(stdout, "  --test-unload                     Invoke DriverObject->DriverUnload after DriverEntry/replay\n");
    fprintf(stdout, "  --fast-tcg                        Skip global UC_HOOK_BLOCK to enable TCG block chaining\n");
    fprintf(stdout, "  --no-fast-tcg                     Disable TCG block chaining (even under --backend auto)\n");
    fprintf(stdout, "  --backend <unicorn|auto|whp>      Select CPU backend (default: auto; unicorn forces Unicorn 2)\n");
    fprintf(stdout, "  --whp-nested <auto|on|off>        AMD Nested SVM mode on WHP (default: auto; zero 0xCC patching)\n");
    fprintf(stdout, "  --whp-insn-traps <auto|on|off>    WHP 0xCC trap policy (default: auto, integrity-safe)\n");
    fprintf(stdout, "  --whp-check                       Probe Windows Hypervisor Platform availability and exit\n");
    fprintf(stdout, "  --host-step-simd                  Opt-in native host CPU stepping for unhandled SIMD/BMI opcodes\n");
    fprintf(stdout, "  --host-cpuid                      Pass host CPUID leaves through instead of hermetic synthetic CPU baseline\n");
    fprintf(stdout, "  --afl-bitmap <file>               Write 65,536-byte AFL++ edge coverage bitmap\n");
    fprintf(stdout, "  --coverage-out <file>             Write sorted edge coverage TSV (from, to, hits)\n");
    fprintf(stdout, "  --coverage-base <file>            Load baseline coverage TSV and report new edges\n");
    fprintf(stdout, "  --whp-cov-nodes <file>            Opt-in WHP one-shot 0xCC node RVAs file (one per line)\n");
    fprintf(stdout, "  --whp-cov-range <lo:hi>           Opt-in WHP one-shot 0xCC BB-head scan RVA range\n");
    fprintf(stdout, "  --whp-cov-out <file>              Write WHP one-shot node coverage JSON report\n");
    fprintf(stdout, "  --trace <file>                    Record deterministic block execution trace TSV\n");
    fprintf(stdout, "  --check <file>                    Verify execution against baseline trace TSV\n");
    fprintf(stdout, "  --poke <rva>=<val>[:<1|2|4|8>]    Patch driver image bytes before execution (repeatable)\n");
    fprintf(stdout, "  --watch-rva <rva>                 Log hits and GPRs at driver RVA (repeatable)\n");
    fprintf(stdout, "  --stop-rva <rva>                  Stop emulation cleanly when driver RVA is reached\n");
    fprintf(stdout, "  --precreate-event <nt-path>       Pre-create a signaled named kernel event (repeatable)\n");
    fprintf(stdout, "  --precreate-section <path>[:<sz>] Pre-create a named kernel section (repeatable)\n");
    fprintf(stdout, "  --gdb <port>                      Start x86-64 GDB RSP server on 127.0.0.1:<port> (1..65535)\n");
    fprintf(stdout, "  --pause                           Pause before starting emulation\n");
}

ParseResult ParseArgs(int Argc, char* Argv[]) {
    ParseResult Res;
    const char* Exe = (Argc > 0 && Argv[0]) ? Argv[0] : "KEVLAR.exe";

    for (int I = 1; I < Argc; ++I) {
        std::string Arg = Argv[I];
        if (Arg == "--help" || Arg == "-h") {
            PrintUsage(Exe);
            Res.Status = ParseStatus::ExitOk;
            Res.ExitCode = 0;
            return Res;
        }
        if (Arg == "--version") {
            PrintVersion();
            Res.Status = ParseStatus::ExitOk;
            Res.ExitCode = 0;
            return Res;
        }
        if (Arg == "--whp-check") {
            const auto& ProbeRes = WhpDynLoad::ProbeWithSmokePartition();
            fprintf(stdout, "%s", WhpDynLoad::FormatProbeJson(ProbeRes).c_str());
            Res.Status = ParseStatus::ExitOk;
            Res.ExitCode = ProbeRes.Available ? 0 : 2;
            return Res;
        }
        if (Arg.rfind("--", 0) == 0) {
            const char* Val = nullptr;
            if (Arg == "--batch") {
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--fast-tcg") {
                KevlarGlobal::FastTcgMode = true;
                KevlarGlobal::FastTcgExplicitOn = true;
                KevlarGlobal::FastTcgExplicitOff = false;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--no-fast-tcg") {
                KevlarGlobal::FastTcgMode = false;
                KevlarGlobal::FastTcgExplicitOff = true;
                KevlarGlobal::FastTcgExplicitOn = false;
            } else if (Arg == "--backend") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                WhpDynLoad::BackendMode Mode = WhpDynLoad::BackendMode::Unicorn;
                if (!WhpDynLoad::ParseBackendMode(Val, Mode)) {
                    fprintf(stderr, "Invalid value for --backend: '%s' (expected unicorn, auto, or whp)\n", Val ? Val : "");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::RequestedBackend = WhpDynLoad::BackendModeName(Mode);
            } else if (Arg == "--whp-nested") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                WhpDynLoad::NestedVirtPolicy Policy = WhpDynLoad::NestedVirtPolicy::Auto;
                if (!WhpDynLoad::ParseNestedVirtPolicy(Val, Policy)) {
                    fprintf(stderr, "Invalid value for --whp-nested: '%s' (expected auto, on, or off)\n", Val ? Val : "");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::WhpNestedMode = WhpDynLoad::NestedVirtPolicyName(Policy);
            } else if (Arg == "--whp-insn-traps") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarBackend::InsnTrapPolicy Policy = KevlarBackend::InsnTrapPolicy::Auto;
                if (!KevlarBackend::ParseInsnTrapPolicy(Val, Policy)) {
                    fprintf(stderr, "Invalid value for --whp-insn-traps: '%s' (expected auto, on, or off)\n", Val ? Val : "");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::WhpInsnTrapsMode = KevlarBackend::InsnTrapPolicyName(Policy);
            } else if (Arg == "--host-step-simd") {
                KevlarGlobal::HostStepSimdEnabled = true;
            } else if (Arg == "--host-cpuid") {
                KevlarGlobal::HostCpuidPassthrough = true;
            } else if (Arg == "--diag") {
                UnicornEmu::DiagnosticHooksEnabled = true;
            } else if (Arg == "--no-seh") {
                UnicornEmu::SehDispatchEnabled = false;
            } else if (Arg == "--modreads") {
                UnicornEmu::ModuleReadLoggingEnabled = true;
            } else if (Arg == "--intel") {
                UnicornEmu::IntelCpuSpoofEnabled = true;
            } else if (Arg == "--watch-drv-writes") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Lo = 0, Hi = 0;
                if (!ParseWatchRange(Val, Lo, Hi)) {
                    fprintf(stderr, "Invalid --watch-drv-writes range: '%s' (expected <lo>:<hi> with hi > lo)\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::WatchDrvWrites = true;
                KevlarGlobal::WatchDrvLoRva = Lo;
                KevlarGlobal::WatchDrvHiRva = Hi;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--offline") {
                KevlarGlobal::OfflineMode = true;
                KevlarGlobal::BatchMode = true;
                KevlarGlobal::IoctlWaitTimeoutMs = 2500;
            } else if (Arg == "--download-symbols") {
                KevlarGlobal::OfflineMode = false;
            } else if (Arg == "--no-tpm") {
                KevlarGlobal::DisableTpm = true;
            } else if (Arg == "--cpus") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Cpus = 0;
                if (!ParseBoundedU64("--cpus", Val, 1, 64, Cpus)) {
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::OverrideCpuCount = (uint32_t)Cpus;
            } else if (Arg == "--pdb-cache") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::CustomPdbCacheDir = Val;
            } else if (Arg == "--max-seconds") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Secs = 0;
                if (!ParseBoundedU64("--max-seconds", Val, 0, 86400, Secs)) {
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::MaxSeconds = (unsigned int)Secs;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--max-insns") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Insns = 0;
                if (!ParseBoundedU64("--max-insns", Val, 0, (std::numeric_limits<uint64_t>::max)(), Insns)) {
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::MaxInsns = (unsigned long long)Insns;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--out-dir") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                std::string OutArg = Val;
                if (!OutArg.empty() && OutArg.back() != '\\' && OutArg.back() != '/') {
                    OutArg.push_back('\\');
                }
                KevlarGlobal::OutDir = OutArg;
            } else if (Arg == "--summary-json" || Arg == "--json-report") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::SummaryJsonPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--host-proc-name") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::HostProcName = Val;
            } else if (Arg == "--host-proc-path") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                std::string RawPath = Val;
                if (RawPath.empty()) {
                    fprintf(stderr, "Invalid --host-proc-path value: must not be empty\n");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                int Need = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, RawPath.c_str(), -1, nullptr, 0);
                if (Need <= 1) {
                    fprintf(stderr, "Invalid --host-proc-path value: must be valid UTF-8\n");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                std::wstring WPath((size_t)(Need - 1), L'\0');
                MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, RawPath.c_str(), -1, &WPath[0], Need);
                KevlarGlobal::HostProcPathW = std::move(WPath);
            } else if (Arg == "--profile") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::ProfileJsonPath = Val;
            } else if (Arg == "--ci-config") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::CiConfigJsonPath = Val;
            } else if (Arg == "--timing-model") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::TimingModelJsonPath = Val;
            } else if (Arg == "--profile-kstruct") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::ProfileKstructPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--dump-sysinfo") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::DumpSysinfoPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--save-snapshot") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::SaveSnapshotDir = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--save-snapshot-on-symlink") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::SaveSnapshotOnSymlinkDir = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--load-snapshot") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::LoadSnapshotDir = Val;
                KevlarGlobal::BatchMode = true;
                KevlarGlobal::IoctlWaitTimeoutMs = 2500;
            } else if (Arg == "--resume-snapshot") {
                KevlarGlobal::ResumeSnapshot = true;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--bb-ring") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Cap = 0;
                if (!ParseBoundedU64("--bb-ring", Val, 0, 1000000, Cap)) {
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::BbRingCapacity = (uint32_t)Cap;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--replay-ioctl") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::ReplayIoctlJsonPath = Val;
                KevlarGlobal::BatchMode = true;
                KevlarGlobal::IoctlWaitTimeoutMs = 2500;
            } else if (Arg == "--test-unload") {
                KevlarGlobal::TestDriverUnload = true;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--afl-bitmap") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::AflBitmapPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--coverage-out") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::CoverageOutPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--coverage-base") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::CoverageBasePath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--whp-cov-nodes") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::WhpCovNodesPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--whp-cov-range") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Lo = 0, Hi = 0;
                if (!KevlarBackend::WhpNodeCoverage::ParseRangeSpec(Val, Lo, Hi)) {
                    fprintf(stderr, "Invalid --whp-cov-range value: '%s' (expected <lo>:<hi> with hi > lo)\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::WhpCovRanges.emplace_back(Lo, Hi);
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--whp-cov-out") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::WhpCovOutPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--trace") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::TraceOutPath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--check") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::CheckTracePath = Val;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--poke") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                KevlarGlobal::PokeSpec Spec{};
                if (!ParsePokeSpec(Val, Spec)) {
                    fprintf(stderr, "Invalid --poke value: '%s' (expected <rva>=<val>[:1|2|4|8])\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::PokeList.push_back(Spec);
            } else if (Arg == "--watch-rva") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Rva = 0;
                if (!ParseStrictU64(Val, Rva, true)) {
                    fprintf(stderr, "Invalid --watch-rva value: '%s' (expected hex or decimal RVA)\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::WatchRvas.push_back(Rva);
            } else if (Arg == "--stop-rva") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Rva = 0;
                if (!ParseStrictU64(Val, Rva, true)) {
                    fprintf(stderr, "Invalid --stop-rva value: '%s' (expected hex or decimal RVA)\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::HasStopRva = true;
                KevlarGlobal::StopRva = Rva;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--precreate-event") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                if (!Val || Val[0] == '\0') {
                    fprintf(stderr, "Invalid --precreate-event value: empty path\n");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                int WideLen = MultiByteToWideChar(CP_UTF8, 0, Val, -1, nullptr, 0);
                if (WideLen <= 1) {
                    fprintf(stderr, "Invalid --precreate-event value: '%s'\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                std::wstring WPath((size_t)(WideLen - 1), L'\0');
                MultiByteToWideChar(CP_UTF8, 0, Val, -1, WPath.data(), WideLen);
                KevlarGlobal::PrecreateEvents.push_back(std::move(WPath));
            } else if (Arg == "--precreate-section") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                std::string RawSpec = Val ? Val : "";
                std::string PathStr = RawSpec;
                uint64_t Size = 0x10000ULL;
                const size_t LastColon = RawSpec.rfind(':');
                const size_t LastSlash = RawSpec.rfind('\\');
                if (LastColon != std::string::npos && (LastSlash == std::string::npos || LastColon > LastSlash)) {
                    PathStr = RawSpec.substr(0, LastColon);
                    std::string SzStr = RawSpec.substr(LastColon + 1);
                    if (!ParseStrictU64(SzStr.c_str(), Size, true) || Size < 0x1000ULL || Size > 0x10000000ULL) {
                        fprintf(stderr, "Invalid --precreate-section size: '%s' (expected [0x1000, 0x10000000])\n", SzStr.c_str());
                        Res.Status = ParseStatus::ExitError;
                        Res.ExitCode = 1;
                        return Res;
                    }
                }
                if (PathStr.empty()) {
                    fprintf(stderr, "Invalid --precreate-section value: empty path\n");
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                int WideLen = MultiByteToWideChar(CP_UTF8, 0, PathStr.c_str(), -1, nullptr, 0);
                if (WideLen <= 1) {
                    fprintf(stderr, "Invalid --precreate-section value: '%s'\n", Val);
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                std::wstring WPath((size_t)(WideLen - 1), L'\0');
                MultiByteToWideChar(CP_UTF8, 0, PathStr.c_str(), -1, WPath.data(), WideLen);
                KevlarGlobal::PrecreateSections.push_back({ std::move(WPath), Size });
            } else if (Arg == "--gdb") {
                if (!RequireValue(Arg, I, Argc, Argv, Val, Res)) return Res;
                uint64_t Port = 0;
                if (!ParseBoundedU64("--gdb", Val, 1, 65535, Port)) {
                    Res.Status = ParseStatus::ExitError;
                    Res.ExitCode = 1;
                    return Res;
                }
                KevlarGlobal::GdbPort = (uint16_t)Port;
                KevlarGlobal::BatchMode = true;
            } else if (Arg == "--pause") {
                Res.PauseBeforeRun = true;
            } else {
                fprintf(stderr, "Unknown option: %s\n", Arg.c_str());
                PrintUsage(Exe);
                Res.Status = ParseStatus::ExitError;
                Res.ExitCode = 1;
                return Res;
            }
        } else {
            if (Res.DriverPath.empty()) {
                Res.DriverPath = Arg;
            } else {
                fprintf(stderr, "Multiple driver paths specified: %s and %s\n", Res.DriverPath.c_str(), Arg.c_str());
                PrintUsage(Exe);
                Res.Status = ParseStatus::ExitError;
                Res.ExitCode = 1;
                return Res;
            }
        }
    }

    if (Res.DriverPath.empty()) {
        fprintf(stderr, "Missing required driver path.\n");
        PrintUsage(Exe);
        Res.Status = ParseStatus::ExitError;
        Res.ExitCode = 1;
        return Res;
    }

    {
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
        Flags.WatchRvaCount = KevlarGlobal::WatchRvas.size();

        const bool HasWhpCovInputs = !KevlarGlobal::WhpCovNodesPath.empty() || !KevlarGlobal::WhpCovRanges.empty();
        if (HasWhpCovInputs && KevlarGlobal::WhpCovOutPath.empty()) {
            fprintf(stderr, "--whp-cov-nodes / --whp-cov-range requires --whp-cov-out <file>\n");
            Res.Status = ParseStatus::ExitError;
            Res.ExitCode = 1;
            return Res;
        }
        if (!KevlarGlobal::WhpCovOutPath.empty() && !HasWhpCovInputs) {
            fprintf(stderr, "--whp-cov-out requires --whp-cov-nodes <file> or --whp-cov-range <lo:hi>\n");
            Res.Status = ParseStatus::ExitError;
            Res.ExitCode = 1;
            return Res;
        }
        if (!KevlarGlobal::WhpCovNodesPath.empty()) {
            std::error_code CovEc;
            if (!std::filesystem::is_regular_file(KevlarGlobal::WhpCovNodesPath, CovEc)) {
                fprintf(stderr, "WHP coverage node file not found: %s\n", KevlarGlobal::WhpCovNodesPath.c_str());
                Res.Status = ParseStatus::ExitError;
                Res.ExitCode = 1;
                return Res;
            }
        }
        if (!KevlarGlobal::WhpCovOutPath.empty() && ReqMode == WhpDynLoad::BackendMode::Unicorn) {
            fprintf(stderr, "--whp-cov-out requires --backend whp or --backend auto\n");
            Res.Status = ParseStatus::ExitError;
            Res.ExitCode = 1;
            return Res;
        }

        const auto Sel = WhpDynLoad::ResolveBackendSelection(
            ReqMode, Flags, WhpDynLoad::Probe(), /*WhpExecutionImplemented=*/true);
        if (!Sel.Ok) {
            fprintf(stderr, "%s\n", Sel.ErrorMessage.c_str());
            Res.Status = ParseStatus::ExitError;
            Res.ExitCode = 1;
            return Res;
        }
        KevlarGlobal::FastTcgMode = Sel.EnableFastTcg;
        KevlarGlobal::UseWhpBackend = (Sel.Active == WhpDynLoad::BackendMode::Whp);
        KevlarGlobal::WhpAllowFallbackToUnicorn = (ReqMode == WhpDynLoad::BackendMode::Auto);
    }

    return Res;
}

} // namespace KevlarCli
