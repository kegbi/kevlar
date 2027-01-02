#include "core/diagnostics/exec_trace.h"

#include "core/exec/unicorn_engine.h"
#include "host/config/config.h"
#include <Logger/Logger.h>

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <map>
#include <mutex>
#include <string>
#include <vector>

namespace ExecTrace {

namespace detail {
    std::atomic<bool> gTraceActive{false};
    std::atomic<bool> gCheckActive{false};
}

namespace {

struct TraceStep {
    uint64_t Rip = 0;
    uint32_t Size = 0;
};

std::mutex gMu;
std::string gTraceOutPath;
std::string gCheckInPath;
std::ofstream gTraceFile;
std::vector<char> gTraceFileBuf;
std::vector<TraceStep> gBaseline;
uint64_t gStep = 0;
DivergenceInfo gDiv{};
std::map<uint64_t, uint64_t> gWatchCounts;

bool LoadTraceBaseline(const std::string& Path, std::vector<TraceStep>& Out) {
    std::ifstream In(Path, std::ios::binary);
    if (!In.is_open()) return false;
    Out.clear();
    std::string Line;
    while (std::getline(In, Line)) {
        if (Line.empty() || Line[0] == '#') continue;
        if (Line.rfind("step\t", 0) == 0) continue;
        size_t T1 = Line.find('\t');
        if (T1 == std::string::npos) continue;
        size_t T2 = Line.find('\t', T1 + 1);
        if (T2 == std::string::npos) continue;
        size_t T3 = Line.find('\t', T2 + 1);
        std::string RipStr = Line.substr(T1 + 1, T2 - T1 - 1);
        std::string SzStr = (T3 == std::string::npos) ? Line.substr(T2 + 1) : Line.substr(T2 + 1, T3 - T2 - 1);
        char* E1 = nullptr;
        char* E2 = nullptr;
        unsigned long long Rip = std::strtoull(RipStr.c_str(), &E1, 0);
        unsigned long long Sz = std::strtoull(SzStr.c_str(), &E2, 0);
        if (E1 == RipStr.c_str() || E2 == SzStr.c_str()) return false;
        Out.push_back({ (uint64_t)Rip, (uint32_t)Sz });
    }
    return true;
}

void RecordWatchRvaHit(uc_engine* Uc, uint64_t Address, uint32_t Size, void* UserData) {
    (void)Size;
    const uint64_t Rva = (uint64_t)(uintptr_t)UserData;
    uint64_t HitNum = 0;
    {
        std::lock_guard<std::mutex> Guard(gMu);
        HitNum = ++gWatchCounts[Rva];
    }
    if (HitNum <= 256 || (HitNum % 1000) == 0) {
        uint64_t Rax = 0, Rcx = 0, Rdx = 0, Rbx = 0, Rsp = 0, R8 = 0, R9 = 0;
        static int RegIds[7] = {
            UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RBX,
            UC_X86_REG_RSP, UC_X86_REG_R8, UC_X86_REG_R9
        };
        void* RegVals[7] = { &Rax, &Rcx, &Rdx, &Rbx, &Rsp, &R8, &R9 };
        uc_reg_read_batch(Uc, RegIds, RegVals, 7);
        Logger::Log(
            "{YEL}[WATCH-RVA] rva=0x%llx addr=0x%llx hit=%llu RAX=0x%llx RCX=0x%llx RDX=0x%llx RBX=0x%llx RSP=0x%llx R8=0x%llx R9=0x%llx{RESET}\n",
            (unsigned long long)Rva, (unsigned long long)Address, (unsigned long long)HitNum,
            (unsigned long long)Rax, (unsigned long long)Rcx, (unsigned long long)Rdx,
            (unsigned long long)Rbx, (unsigned long long)Rsp,
            (unsigned long long)R8, (unsigned long long)R9);
    }
}

} // namespace

bool Initialize(const std::string& TraceOutPath, const std::string& CheckInPath) {
    Reset();
    std::lock_guard<std::mutex> Guard(gMu);
    gTraceOutPath = TraceOutPath;
    gCheckInPath = CheckInPath;

    if (!TraceOutPath.empty()) {
        if (gTraceFileBuf.empty()) gTraceFileBuf.resize(256u * 1024u);
        gTraceFile.rdbuf()->pubsetbuf(gTraceFileBuf.data(), gTraceFileBuf.size());
        gTraceFile.open(TraceOutPath, std::ios::binary | std::ios::trunc);
        if (!gTraceFile.is_open()) {
            Logger::Log("{RED}[TRACE] Failed to open trace output: %s{RESET}\n", TraceOutPath.c_str());
            return false;
        }
        gTraceFile << "step\trip\tsize\trax\trcx\trdx\trsp\n";
        detail::gTraceActive.store(true, std::memory_order_release);
        Logger::Log("{CYN}[TRACE] Recording execution trace to %s{RESET}\n", TraceOutPath.c_str());
    }

    if (!CheckInPath.empty()) {
        if (!LoadTraceBaseline(CheckInPath, gBaseline)) {
            Logger::Log("{RED}[CHECK] Failed to load baseline trace: %s{RESET}\n", CheckInPath.c_str());
            return false;
        }
        detail::gCheckActive.store(true, std::memory_order_release);
        Logger::Log("{CYN}[CHECK] Loaded %zu trace steps from %s{RESET}\n", gBaseline.size(), CheckInPath.c_str());
    }
    return true;
}

void OnBlock(uc_engine* Uc, uint64_t Addr, uint32_t Size) {
    if (!IsTraceOrCheckEnabled()) return;

    const bool DoTrace = detail::gTraceActive.load(std::memory_order_relaxed);
    const bool DoCheck = detail::gCheckActive.load(std::memory_order_relaxed);

    uint64_t Rax = 0, Rcx = 0, Rdx = 0, Rsp = 0;
    static int kBlockRegIds[4] = { UC_X86_REG_RAX, UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_RSP };
    void* BlockRegVals[4] = { &Rax, &Rcx, &Rdx, &Rsp };
    if (DoTrace) {
        uc_reg_read_batch(Uc, kBlockRegIds, BlockRegVals, 4);
    }

    bool StopNow = false;
    {
        std::lock_guard<std::mutex> Guard(gMu);
        const uint64_t Step = gStep++;

        if (DoTrace && gTraceFile.is_open()) {
            char Buf[192] = {};
            int Len = snprintf(Buf, sizeof(Buf), "%llu\t0x%llx\t%u\t0x%llx\t0x%llx\t0x%llx\t0x%llx\n",
                (unsigned long long)Step,
                (unsigned long long)Addr,
                Size,
                (unsigned long long)Rax,
                (unsigned long long)Rcx,
                (unsigned long long)Rdx,
                (unsigned long long)Rsp);
            if (Len > 0) gTraceFile.write(Buf, Len);
        }

        if (DoCheck && !gDiv.Diverged) {
            if (Step >= gBaseline.size()) {
                gDiv.Diverged = true;
                gDiv.Step = Step;
                gDiv.ActualRip = Addr;
                gDiv.ActualSize = Size;
                gDiv.Reason = "extra_steps";
                StopNow = true;
            } else {
                const TraceStep& Exp = gBaseline[(size_t)Step];
                if (Exp.Rip != Addr || Exp.Size != Size) {
                    gDiv.Diverged = true;
                    gDiv.Step = Step;
                    gDiv.ExpectedRip = Exp.Rip;
                    gDiv.ExpectedSize = Exp.Size;
                    gDiv.ActualRip = Addr;
                    gDiv.ActualSize = Size;
                    gDiv.Reason = (Exp.Rip != Addr) ? "rip_mismatch" : "size_mismatch";
                    StopNow = true;
                }
            }
        }
    }

    if (StopNow) {
        if (!DoTrace) {
            uc_reg_read_batch(Uc, kBlockRegIds, BlockRegVals, 4);
        }
        DivergenceInfo Info = GetDivergenceInfo();
        Logger::Log(
            "{RED}[CHECK] DIVERGENCE at step=%llu (%s): expected=0x%llx(sz=%u) actual=0x%llx(sz=%u) RAX=0x%llx RCX=0x%llx RDX=0x%llx RSP=0x%llx{RESET}\n",
            (unsigned long long)Info.Step, Info.Reason.c_str(),
            (unsigned long long)Info.ExpectedRip, Info.ExpectedSize,
            (unsigned long long)Info.ActualRip, Info.ActualSize,
            (unsigned long long)Rax, (unsigned long long)Rcx,
            (unsigned long long)Rdx, (unsigned long long)Rsp);
        KevlarGlobal::SetStopReason("trace_divergence");
        KevlarGlobal::StopRequested = true;
        uc_emu_stop(Uc);
    }
}

bool Finalize(bool& OutDiverged) {
    bool Ok = true;
    OutDiverged = false;
    std::lock_guard<std::mutex> Guard(gMu);
    if (gTraceFile.is_open()) {
        gTraceFile.flush();
        Ok = gTraceFile.good();
        gTraceFile.close();
    }
    if (detail::gCheckActive.load(std::memory_order_relaxed)) {
        if (!gDiv.Diverged && gStep < gBaseline.size() && KevlarGlobal::GetStopReason() == "completed") {
            gDiv.Diverged = true;
            gDiv.Step = gStep;
            gDiv.ExpectedRip = gBaseline[(size_t)gStep].Rip;
            gDiv.ExpectedSize = gBaseline[(size_t)gStep].Size;
            gDiv.Reason = "missing_steps";
            Logger::Log("{RED}[CHECK] DIVERGENCE (missing_steps): stopped at step=%llu, expected %zu total steps{RESET}\n",
                (unsigned long long)gStep, gBaseline.size());
        }
        OutDiverged = gDiv.Diverged;
    }
    return Ok;
}

DivergenceInfo GetDivergenceInfo() {
    std::lock_guard<std::mutex> Guard(gMu);
    return gDiv;
}

void InitWatchRvas(const std::vector<uint64_t>& WatchRvas) {
    if (WatchRvas.empty()) return;
    std::lock_guard<std::mutex> Guard(gMu);
    for (uint64_t Rva : WatchRvas) {
        if (!gWatchCounts.contains(Rva)) {
            gWatchCounts[Rva] = 0;
        }
    }
}

void RecordWatchRvaHitFromRegs(
    uint64_t Rva, uint64_t Address,
    uint64_t Rax, uint64_t Rcx, uint64_t Rdx, uint64_t Rbx,
    uint64_t Rsp, uint64_t R8, uint64_t R9)
{
    uint64_t HitNum = 0;
    {
        std::lock_guard<std::mutex> Guard(gMu);
        HitNum = ++gWatchCounts[Rva];
    }
    if (HitNum <= 256 || (HitNum % 1000) == 0) {
        Logger::Log(
            "{YEL}[WATCH-RVA] rva=0x%llx addr=0x%llx hit=%llu RAX=0x%llx RCX=0x%llx RDX=0x%llx RBX=0x%llx RSP=0x%llx R8=0x%llx R9=0x%llx{RESET}\n",
            (unsigned long long)Rva, (unsigned long long)Address, (unsigned long long)HitNum,
            (unsigned long long)Rax, (unsigned long long)Rcx, (unsigned long long)Rdx,
            (unsigned long long)Rbx, (unsigned long long)Rsp,
            (unsigned long long)R8, (unsigned long long)R9);
    }
}

bool InstallWatchRvaHooks(uc_engine* Uc, const std::vector<uint64_t>& WatchRvas) {
    if (!Uc || WatchRvas.empty()) return true;
    {
        std::lock_guard<std::mutex> Guard(gMu);
        for (uint64_t Rva : WatchRvas) {
            if (!gWatchCounts.contains(Rva)) {
                gWatchCounts[Rva] = 0;
            }
        }
    }
    using WatchFn = void(*)(uc_engine*, uint64_t, uint32_t, void*);
    static WatchFn WatchPtr = RecordWatchRvaHit;
    bool AllOk = true;
    for (uint64_t Rva : WatchRvas) {
        const uint64_t TargetVa = DRIVER_BASE_UC + Rva;
        uc_hook Hh = 0;
        uc_err Err = uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)WatchPtr, (void*)(uintptr_t)Rva, TargetVa, TargetVa);
        if (Err != UC_ERR_OK) {
            Logger::Log("{RED}[WATCH-RVA] Failed to hook rva=0x%llx (0x%llx): %s{RESET}\n",
                (unsigned long long)Rva, (unsigned long long)TargetVa, uc_strerror(Err));
            AllOk = false;
        } else {
            Logger::Log("{CYN}[WATCH-RVA] Installed hook at rva=0x%llx (0x%llx){RESET}\n",
                (unsigned long long)Rva, (unsigned long long)TargetVa);
        }
    }
    return AllOk;
}

namespace {
void OnStopRvaHit(uc_engine* Uc, uint64_t Address, uint32_t Size, void* UserData) {
    (void)Size;
    const uint64_t Rva = (uint64_t)(uintptr_t)UserData;
    Logger::Log("{YEL}[STOP-RVA] hit rva=0x%llx addr=0x%llx{RESET}\n",
        (unsigned long long)Rva, (unsigned long long)Address);
    KevlarGlobal::SetStopReason("stop_rva");
    KevlarGlobal::StopRequested = true;
    uc_emu_stop(Uc);
}
} // namespace

bool InstallStopRvaHook(uc_engine* Uc, uint64_t StopRva) {
    if (!Uc) return true;
    const uint64_t TargetVa = DRIVER_BASE_UC + StopRva;
    uc_hook Hh = 0;
    uc_err Err = uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)OnStopRvaHit, (void*)(uintptr_t)StopRva, TargetVa, TargetVa);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}[STOP-RVA] Failed to hook rva=0x%llx (0x%llx): %s{RESET}\n",
            (unsigned long long)StopRva, (unsigned long long)TargetVa, uc_strerror(Err));
        return false;
    }
    Logger::Log("{CYN}[STOP-RVA] Installed hook at rva=0x%llx (0x%llx){RESET}\n",
        (unsigned long long)StopRva, (unsigned long long)TargetVa);
    return true;
}

std::vector<WatchRvaHit> GetWatchRvaHits() {
    std::lock_guard<std::mutex> Guard(gMu);
    std::vector<WatchRvaHit> Out;
    Out.reserve(gWatchCounts.size());
    for (const auto& [Rva, Hits] : gWatchCounts) {
        Out.push_back({ Rva, Hits });
    }
    return Out;
}

void Reset() {
    detail::gTraceActive.store(false, std::memory_order_release);
    detail::gCheckActive.store(false, std::memory_order_release);
    std::lock_guard<std::mutex> Guard(gMu);
    if (gTraceFile.is_open()) gTraceFile.close();
    gTraceOutPath.clear();
    gCheckInPath.clear();
    gBaseline.clear();
    gStep = 0;
    gDiv = {};
    gWatchCounts.clear();
}

} // namespace ExecTrace
