#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/debug/gdb_stub.h"
#include "api/ke/ke_timer.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include <intrin.h>
#include <atomic>
#include <cmath>

thread_local uint64_t TlsLastRdtscValue = 0;
thread_local int64_t TlsLastRdtscQpc = 0;
thread_local bool TlsCpuidBetweenRdtsc = false;
thread_local int TlsShortIntervalCount = 0;

namespace {
std::atomic<int64_t> gVirtualSleepBias100Ns{ 0 };
std::atomic<int64_t> gVirtualSystemTimeOffset100Ns{ 0 };
std::atomic<uint32_t> gVirtualTimerResolution100Ns{ 156250u };
std::atomic<int64_t> gMaxEmulatedQpcElapsed{ 0 };
std::atomic<uint64_t> gLastIssuedTsc{ 0 };
std::atomic<int64_t> gTotalHostPauseQpc{ 0 };
std::atomic<uint64_t> gHostPauseSeq{ 0 }; // odd while actively paused in GDB, even otherwise
std::atomic<bool> gKusdFrozen{ false };
std::mutex gHostPauseMutex;
uint32_t gHostPauseDepth = 0;
int64_t gHostPauseStartQpc = 0;
std::mutex gKusdWriteLock;

uint64_t Scale100NsToHz(int64_t Time100Ns, uint64_t FreqHz) {
    if (Time100Ns <= 0 || FreqHz == 0) return 0;
    uint64_t T = (uint64_t)Time100Ns;
    uint64_t Sec = T / 10000000ULL;
    uint64_t Rem = T % 10000000ULL;
    uint64_t HighProd = 0;
    uint64_t LowProd = _umul128(Rem, FreqHz, &HighProd);
    uint64_t SubTicks = 0;
    if (HighProd == 0) {
        SubTicks = LowProd / 10000000ULL;
    } else {
        SubTicks = (uint64_t)(((double)Rem * (double)FreqHz) / 10000000.0);
    }
    return Sec * FreqHz + SubTicks;
}
} // namespace

uint64_t TscFastRand() {
    static thread_local uint64_t State = (__rdtsc() ^ (uint64_t)GetCurrentThreadId()) | 1ULL;
    State ^= State << 13;
    State ^= State >> 7;
    State ^= State << 17;
    return State;
}

int64_t TscGaussianJitter(double Stddev) {
    static thread_local bool HasSpare = false;
    static thread_local double Spare = 0.0;
    if (HasSpare) {
        HasSpare = false;
        return (int64_t)(Spare * Stddev);
    }
    HasSpare = true;
    double U, V, S;
    do {
        U = (double)(TscFastRand() & 0xFFFFFFFF) / 4294967295.0 * 2.0 - 1.0;
        V = (double)(TscFastRand() & 0xFFFFFFFF) / 4294967295.0 * 2.0 - 1.0;
        S = U * U + V * V;
    } while (S >= 1.0 || S == 0.0);
    double Mul = sqrt(-2.0 * log(S) / S);
    Spare = V * Mul;
    return (int64_t)(U * Mul * Stddev);
}

int64_t ReadKSystemTime(const volatile uint8_t* Slot) {
    if (!Slot) return 0;
    auto Parts = (const volatile uint32_t*)Slot;
    for (int Attempt = 0; Attempt < 16; Attempt++) {
        uint32_t High1 = Parts[1];
        _ReadWriteBarrier();
        uint32_t Low = Parts[0];
        _ReadWriteBarrier();
        uint32_t High2 = Parts[2];
        if (High1 == High2) {
            return (int64_t)(((uint64_t)High1 << 32) | (uint64_t)Low);
        }
    }
    return (int64_t)(((uint64_t)Parts[1] << 32) | (uint64_t)Parts[0]);
}

void WriteKSystemTime(volatile uint8_t* Slot, int64_t Val) {
    if (!Slot) return;
    auto Parts = (volatile uint32_t*)Slot;
    uint32_t Low = (uint32_t)((uint64_t)Val & 0xFFFFFFFFULL);
    uint32_t High = (uint32_t)(((uint64_t)Val >> 32) & 0xFFFFFFFFULL);
    Parts[2] = High; // High2Time first
    _ReadWriteBarrier();
    Parts[0] = Low;  // LowPart
    _ReadWriteBarrier();
    Parts[1] = High; // High1Time last
}

uint64_t GetVirtualTscHz() {
    const auto& Tm = KevlarTelemetry::GetTimingModelRef();
    if (Tm.Loaded) {
        if (Tm.TscHz >= 1000000.0) {
            return (uint64_t)Tm.TscHz;
        }
        if (Tm.TscToQpcRatio > 1.0) {
            int64_t QHz = (Tm.QpcHz >= 100000.0)
                ? (int64_t)Tm.QpcHz
                : (UnicornEmu::QpcFrequency > 0 ? UnicornEmu::QpcFrequency : 10000000LL);
            return (uint64_t)(Tm.TscToQpcRatio * (double)QHz);
        }
    }
    return 3000000000ULL;
}

int64_t GetVirtualQpcHz() {
    const auto& Tm = KevlarTelemetry::GetTimingModelRef();
    if (Tm.Loaded && Tm.QpcHz >= 100000.0) {
        return (int64_t)Tm.QpcHz;
    }
    return (UnicornEmu::QpcFrequency > 0) ? UnicornEmu::QpcFrequency : 10000000LL;
}

int64_t GetBootUptime100Ns() {
    return kKevlarBootUptime100Ns;
}

int64_t GetBootSystemTime100Ns() {
    return UnicornEmu::EmulationStartSystemTime - kKevlarBootUptime100Ns;
}

double GetEffectiveEmulationSpeedRatio() {
    return EmulationSpeedRatio;
}

int64_t GetVirtualTimeZoneBias100Ns() {
    return 0LL; // Hermetic UTC virtual timezone (never leaks host TimeZoneBias)
}

void AddHostPauseQpcTicks(int64_t DeltaQpc) {
    if (DeltaQpc > 0) {
        gTotalHostPauseQpc.fetch_add(DeltaQpc, std::memory_order_acq_rel);
        UnicornEmu::HookTimeAccumulated.fetch_add(DeltaQpc, std::memory_order_acq_rel);
    }
}

void BeginHostPauseScope() {
    std::lock_guard<std::mutex> Guard(gHostPauseMutex);
    if (gHostPauseDepth++ == 0) {
        LARGE_INTEGER Now{};
        QueryPerformanceCounter(&Now);
        gHostPauseStartQpc = Now.QuadPart;
        gHostPauseSeq.fetch_add(1ULL, std::memory_order_release); // transitions even -> odd (paused)
    }
}

void EndHostPauseScope() {
    std::lock_guard<std::mutex> Guard(gHostPauseMutex);
    if (gHostPauseDepth == 0)
        return;
    if (--gHostPauseDepth == 0) {
        LARGE_INTEGER Now{};
        QueryPerformanceCounter(&Now);
        const int64_t Delta = (Now.QuadPart > gHostPauseStartQpc) ? (Now.QuadPart - gHostPauseStartQpc) : 0;
        gHostPauseStartQpc = 0;
        if (Delta > 0) {
            gTotalHostPauseQpc.fetch_add(Delta, std::memory_order_acq_rel);
            UnicornEmu::HookTimeAccumulated.fetch_add(Delta, std::memory_order_acq_rel);
        }
        gHostPauseSeq.fetch_add(1ULL, std::memory_order_release); // transitions odd -> even AFTER HookTimeAccumulated update
    }
}

bool IsHostPauseActive() {
    return (gHostPauseSeq.load(std::memory_order_acquire) & 1ULL) != 0ULL;
}

int64_t GetTotalHostPauseQpcTicks() {
    if (!IsHostPauseActive()) {
        return gTotalHostPauseQpc.load(std::memory_order_acquire);
    }
    std::lock_guard<std::mutex> Guard(gHostPauseMutex);
    int64_t Base = gTotalHostPauseQpc.load(std::memory_order_relaxed);
    if (gHostPauseDepth > 0) {
        LARGE_INTEGER Now{};
        QueryPerformanceCounter(&Now);
        if (Now.QuadPart > gHostPauseStartQpc) {
            Base += (Now.QuadPart - gHostPauseStartQpc);
        }
    }
    return Base;
}

void AdvanceVirtualSleep100Ns(int64_t Delta100Ns) {
    if (Delta100Ns > 0) {
        gVirtualSleepBias100Ns.fetch_add(Delta100Ns, std::memory_order_acq_rel);
        UnicornEmu::UpdateKusdTimeValues();
        KeNotifyTimerVirtualClockAdvanced();
    }
}

int64_t GetVirtualSleepBias100Ns() {
    return gVirtualSleepBias100Ns.load(std::memory_order_acquire);
}

uint64_t GetLastIssuedVirtualTsc() {
    return ReadMonotonicVirtualTsc();
}

void RestoreSnapshotVirtualClockState(int64_t SleepBias100Ns, uint64_t LastIssuedTsc) {
    if (SleepBias100Ns >= 0) {
        gVirtualSleepBias100Ns.store(SleepBias100Ns, std::memory_order_release);
    }
    if (LastIssuedTsc > 0) {
        uint64_t Prev = gLastIssuedTsc.load(std::memory_order_relaxed);
        while (LastIssuedTsc > Prev &&
               !gLastIssuedTsc.compare_exchange_weak(Prev, LastIssuedTsc, std::memory_order_release)) {
        }
    }
    UnicornEmu::UpdateKusdTimeValues();
    KeNotifyTimerVirtualClockAdvanced();
}

int64_t GetVirtualQpcElapsed() {
    const double Ratio = GetEffectiveEmulationSpeedRatio();
    int64_t EmulatedElapsed = (int64_t)((double)GetEmulatedQpcElapsed() / Ratio);
    int64_t Sleep100Ns = gVirtualSleepBias100Ns.load(std::memory_order_relaxed);
    int64_t HostFreq = (UnicornEmu::QpcFrequency > 0) ? UnicornEmu::QpcFrequency : 10000000LL;
    int64_t TotalHostQpc = EmulatedElapsed + (int64_t)Scale100NsToHz(Sleep100Ns, (uint64_t)HostFreq);
    int64_t VirtFreq = GetVirtualQpcHz();
    if (VirtFreq != HostFreq && HostFreq > 0) {
        return (int64_t)(((double)TotalHostQpc * (double)VirtFreq) / (double)HostFreq);
    }
    return TotalHostQpc;
}

int64_t ComputeVirtualElapsed100NsAt(int64_t NowQpc) {
    int64_t Sleep100Ns = gVirtualSleepBias100Ns.load(std::memory_order_relaxed);
    if (UnicornEmu::QpcFrequency <= 0) return Sleep100Ns;
    const double Ratio = GetEffectiveEmulationSpeedRatio();
    int64_t CpuQpc = (int64_t)((double)GetEmulatedQpcElapsedAt(NowQpc) / Ratio);
    int64_t Freq = UnicornEmu::QpcFrequency;
    int64_t WholeSec = CpuQpc / Freq;
    int64_t RemQpc = CpuQpc % Freq;
    int64_t Cpu100Ns = WholeSec * 10000000LL + (RemQpc * 10000000LL) / Freq;
    return Cpu100Ns + Sleep100Ns;
}

int64_t ComputeVirtualElapsed100Ns() {
    int64_t Sleep100Ns = gVirtualSleepBias100Ns.load(std::memory_order_relaxed);
    if (UnicornEmu::QpcFrequency <= 0) return Sleep100Ns;
    const double Ratio = GetEffectiveEmulationSpeedRatio();
    int64_t CpuQpc = (int64_t)((double)GetEmulatedQpcElapsed() / Ratio);
    int64_t Freq = UnicornEmu::QpcFrequency;
    int64_t WholeSec = CpuQpc / Freq;
    int64_t RemQpc = CpuQpc % Freq;
    int64_t Cpu100Ns = WholeSec * 10000000LL + (RemQpc * 10000000LL) / Freq;
    return Cpu100Ns + Sleep100Ns;
}

int64_t GetVirtualInterruptTime100Ns() {
    return kKevlarBootUptime100Ns + ComputeVirtualElapsed100Ns();
}

int64_t GetVirtualSystemTime100Ns() {
    return UnicornEmu::EmulationStartSystemTime +
           ComputeVirtualElapsed100Ns() +
           gVirtualSystemTimeOffset100Ns.load(std::memory_order_acquire);
}

int64_t GetVirtualSystemTimeOffset100Ns() {
    return gVirtualSystemTimeOffset100Ns.load(std::memory_order_acquire);
}

void SetVirtualSystemTime100Ns(int64_t NewSysTime100Ns, int64_t* OutPreviousSysTime100Ns) {
    const int64_t BaseNow = UnicornEmu::EmulationStartSystemTime + ComputeVirtualElapsed100Ns();
    const int64_t PrevOffset = gVirtualSystemTimeOffset100Ns.exchange(
        NewSysTime100Ns - BaseNow, std::memory_order_acq_rel);
    if (OutPreviousSysTime100Ns) {
        *OutPreviousSysTime100Ns = BaseNow + PrevOffset;
    }
    UnicornEmu::UpdateKusdTimeValues();
    KeNotifyTimerVirtualClockAdvanced();
}

void SetVirtualSystemTimeOffset100Ns(int64_t Offset100Ns) {
    gVirtualSystemTimeOffset100Ns.store(Offset100Ns, std::memory_order_release);
    UnicornEmu::UpdateKusdTimeValues();
    KeNotifyTimerVirtualClockAdvanced();
}

uint32_t GetVirtualTimerResolution100Ns() {
    return gVirtualTimerResolution100Ns.load(std::memory_order_acquire);
}

uint32_t SetVirtualTimerResolution100Ns(uint32_t Desired100Ns, bool SetResolution) {
    constexpr uint32_t kMinRes100Ns = 5000u;   // 0.5 ms
    constexpr uint32_t kMaxRes100Ns = 156250u; // 15.625 ms
    if (!SetResolution) {
        gVirtualTimerResolution100Ns.store(kMaxRes100Ns, std::memory_order_release);
        return kMaxRes100Ns;
    }
    uint32_t Clamped = Desired100Ns;
    if (Clamped < kMinRes100Ns) Clamped = kMinRes100Ns;
    if (Clamped > kMaxRes100Ns) Clamped = kMaxRes100Ns;
    gVirtualTimerResolution100Ns.store(Clamped, std::memory_order_release);
    return Clamped;
}

int64_t GetVirtualQpcCounter() {
    return (int64_t)Scale100NsToHz(GetVirtualInterruptTime100Ns(), (uint64_t)GetVirtualQpcHz());
}

uint64_t GetVirtualTscBase() {
    return Scale100NsToHz(GetVirtualInterruptTime100Ns(), GetVirtualTscHz());
}

uint64_t GetVirtualTscBaseAt(int64_t NowQpc) {
    return Scale100NsToHz(kKevlarBootUptime100Ns + ComputeVirtualElapsed100NsAt(NowQpc), GetVirtualTscHz());
}

void SetKusdFrozen(bool Frozen) {
    gKusdFrozen.store(Frozen, std::memory_order_release);
}

bool IsKusdFrozen() {
    return gKusdFrozen.load(std::memory_order_acquire);
}

DWORD WINAPI KusdUpdaterThread(LPVOID Param) {
    (void)Param;
    while (KusdThreadRunning.load(std::memory_order_acquire)) {
        if (!IsHostPauseActive() && !GdbStub::IsPaused() && !IsKusdFrozen()) {
            UnicornEmu::UpdateKusdTimeValues();
        }
        if (KusdStopEvent) {
            if (WaitForSingleObject(KusdStopEvent, 15) == WAIT_OBJECT_0)
                break;
        } else {
            Sleep(15);
        }
    }
    return 0;
}

void UnicornEmu::InitTimingSpoofing() {
    LARGE_INTEGER Freq, StartQpc;
    QueryPerformanceFrequency(&Freq);
    QueryPerformanceCounter(&StartQpc);

    QpcFrequency = Freq.QuadPart;
    EmulationStartQpc = StartQpc.QuadPart;

    FILETIME Ft{};
    GetSystemTimeAsFileTime(&Ft);
    EmulationStartSystemTime = (int64_t)(((uint64_t)Ft.dwHighDateTime << 32) | (uint64_t)Ft.dwLowDateTime);

    gVirtualSleepBias100Ns.store(0, std::memory_order_relaxed);
    gVirtualSystemTimeOffset100Ns.store(0, std::memory_order_relaxed);
    gVirtualTimerResolution100Ns.store(156250u, std::memory_order_relaxed);
    gMaxEmulatedQpcElapsed.store(0, std::memory_order_relaxed);
    gTotalHostPauseQpc.store(0, std::memory_order_relaxed);
    gKusdFrozen.store(false, std::memory_order_release);
    {
        std::lock_guard<std::mutex> Guard(gHostPauseMutex);
        gHostPauseDepth = 0;
        gHostPauseStartQpc = 0;
        gHostPauseSeq.store(0ULL, std::memory_order_release);
    }
    UnicornEmu::HookTimeAccumulated.store(0, std::memory_order_release);

    uint64_t TscFreq = GetVirtualTscHz();
    int64_t VirtQpcFreq = GetVirtualQpcHz();
    TscPerQpcTick = (double)TscFreq / (double)(QpcFrequency > 0 ? QpcFrequency : 10000000LL);
    VirtualTsc = Scale100NsToHz(kKevlarBootUptime100Ns, TscFreq);
    gLastIssuedTsc.store(VirtualTsc, std::memory_order_relaxed);

    Logger::Log("{GRN}Timing spoofing initialized: HostQpcFreq=%lld VirtQpcHz=%lld VirtTscHz=%llu BootTsc=0x%llx{RESET}\n",
        QpcFrequency, VirtQpcFreq, (unsigned long long)TscFreq, (unsigned long long)VirtualTsc);
}

int64_t GetEmulatedQpcElapsedAt(int64_t NowQpc) {
    for (;;) {
        const uint64_t Seq1 = gHostPauseSeq.load(std::memory_order_acquire);
        if ((Seq1 & 1ULL) != 0ULL) {
            std::lock_guard<std::mutex> Guard(gHostPauseMutex);
            if (gHostPauseDepth > 0) {
                const int64_t RealAtPauseStart = gHostPauseStartQpc - UnicornEmu::EmulationStartQpc;
                int64_t Hooked = UnicornEmu::HookTimeAccumulated.load(std::memory_order_acquire);
                if (Hooked < 0) Hooked = 0;
                int64_t FrozenElapsed = RealAtPauseStart - Hooked;
                if (FrozenElapsed < 0) FrozenElapsed = 0;
                const int64_t PrevMax = gMaxEmulatedQpcElapsed.load(std::memory_order_relaxed);
                return (FrozenElapsed >= PrevMax) ? FrozenElapsed : PrevMax;
            }
            continue;
        }

        int64_t Hooked = UnicornEmu::HookTimeAccumulated.load(std::memory_order_acquire);
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t Seq2 = gHostPauseSeq.load(std::memory_order_acquire);
        if (Seq1 != Seq2) {
            continue;
        }

        if (Hooked < 0) Hooked = 0;
        int64_t RealElapsed = NowQpc - UnicornEmu::EmulationStartQpc;
        int64_t EmulatedElapsed = RealElapsed - Hooked;
        if (EmulatedElapsed < 0) EmulatedElapsed = 0;
        int64_t PrevMax = gMaxEmulatedQpcElapsed.load(std::memory_order_relaxed);
        if (!GdbStub::IsPaused()) {
            while (EmulatedElapsed > PrevMax &&
                   !gMaxEmulatedQpcElapsed.compare_exchange_weak(PrevMax, EmulatedElapsed, std::memory_order_relaxed)) {
            }
        }
        return (EmulatedElapsed >= PrevMax) ? EmulatedElapsed : PrevMax;
    }
}

int64_t GetEmulatedQpcElapsed() {
    for (;;) {
        const uint64_t Seq1 = gHostPauseSeq.load(std::memory_order_acquire);
        if ((Seq1 & 1ULL) != 0ULL) {
            std::lock_guard<std::mutex> Guard(gHostPauseMutex);
            if (gHostPauseDepth > 0) {
                const int64_t RealAtPauseStart = gHostPauseStartQpc - UnicornEmu::EmulationStartQpc;
                int64_t Hooked = UnicornEmu::HookTimeAccumulated.load(std::memory_order_acquire);
                if (Hooked < 0) Hooked = 0;
                int64_t FrozenElapsed = RealAtPauseStart - Hooked;
                if (FrozenElapsed < 0) FrozenElapsed = 0;
                const int64_t PrevMax = gMaxEmulatedQpcElapsed.load(std::memory_order_relaxed);
                return (FrozenElapsed >= PrevMax) ? FrozenElapsed : PrevMax;
            }
            continue;
        }

        LARGE_INTEGER CurrentQpc{};
        QueryPerformanceCounter(&CurrentQpc);
        int64_t Hooked = UnicornEmu::HookTimeAccumulated.load(std::memory_order_acquire);
        std::atomic_thread_fence(std::memory_order_acquire);
        const uint64_t Seq2 = gHostPauseSeq.load(std::memory_order_acquire);
        if (Seq1 != Seq2) {
            continue;
        }

        if (Hooked < 0) Hooked = 0;
        int64_t RealElapsed = CurrentQpc.QuadPart - UnicornEmu::EmulationStartQpc;
        int64_t EmulatedElapsed = RealElapsed - Hooked;
        if (EmulatedElapsed < 0) EmulatedElapsed = 0;
        int64_t PrevMax = gMaxEmulatedQpcElapsed.load(std::memory_order_relaxed);
        if (!GdbStub::IsPaused()) {
            while (EmulatedElapsed > PrevMax &&
                   !gMaxEmulatedQpcElapsed.compare_exchange_weak(PrevMax, EmulatedElapsed, std::memory_order_relaxed)) {
            }
        }
        return (EmulatedElapsed >= PrevMax) ? EmulatedElapsed : PrevMax;
    }
}

uint64_t CommitMonotonicTsc(uint64_t CandidateTsc) {
    uint64_t Prev = gLastIssuedTsc.load(std::memory_order_relaxed);
    for (;;) {
        uint64_t Next = (CandidateTsc > Prev) ? CandidateTsc : (Prev + 12ULL);
        if (gLastIssuedTsc.compare_exchange_weak(Prev, Next, std::memory_order_relaxed)) {
            return Next;
        }
    }
}

uint64_t ReadMonotonicVirtualTsc() {
    uint64_t Base = GetVirtualTscBase();
    uint64_t Last = gLastIssuedTsc.load(std::memory_order_relaxed);
    if (Base >= Last) {
        gLastIssuedTsc.compare_exchange_strong(Last, Base, std::memory_order_relaxed);
        return Base;
    }
    return Last;
}

void UnicornEmu::UpdateKusdTimeValues() {
    if (QpcFrequency == 0 || IsKusdFrozen()) return;
    auto KusdHost = static_cast<volatile uint8_t*>(KusdBlock);
    if (!KusdHost) return;

    std::lock_guard<std::mutex> WriterGuard(gKusdWriteLock);
    const int64_t Elapsed100Ns = ComputeVirtualElapsed100Ns();
    int64_t VirtualInterruptTime = kKevlarBootUptime100Ns + Elapsed100Ns;
    int64_t VirtualSystemTime = EmulationStartSystemTime + Elapsed100Ns +
        gVirtualSystemTimeOffset100Ns.load(std::memory_order_acquire);
    int64_t VirtualTickCount = VirtualInterruptTime / 156250LL;
    int64_t VirtualTzBias = GetVirtualTimeZoneBias100Ns();

    WriteKSystemTime(KusdHost + 0x08, VirtualInterruptTime);
    WriteKSystemTime(KusdHost + 0x14, VirtualSystemTime);
    WriteKSystemTime(KusdHost + 0x20, VirtualTzBias);
    WriteKSystemTime(KusdHost + 0x320, VirtualTickCount);
    *(volatile uint32_t*)(KusdHost + 0x00) = (uint32_t)(VirtualTickCount & 0xFFFFFFFFULL);
}
