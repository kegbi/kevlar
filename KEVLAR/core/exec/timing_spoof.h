#pragma once

#include <cstdint>
#include <windows.h>

extern thread_local uint64_t TlsLastRdtscValue;
extern thread_local int64_t TlsLastRdtscQpc;
extern thread_local bool TlsCpuidBetweenRdtsc;
extern thread_local int TlsShortIntervalCount;

static constexpr double EmulationSpeedRatio = 250.0;
static constexpr double ShortIntervalThreshold = 0.002;
static constexpr int BusyWaitThreshold = 50;
static constexpr int64_t kKevlarBootUptime100Ns = 180LL * 10000000LL; // 180s boot uptime

uint64_t TscFastRand();
int64_t TscGaussianJitter(double Stddev);
double GetEffectiveEmulationSpeedRatio();
int64_t GetVirtualTimeZoneBias100Ns();
void AddHostPauseQpcTicks(int64_t DeltaQpc);
void BeginHostPauseScope();
void EndHostPauseScope();
bool IsHostPauseActive();
int64_t GetTotalHostPauseQpcTicks();
int64_t GetEmulatedQpcElapsed();
int64_t GetEmulatedQpcElapsedAt(int64_t NowQpc);
int64_t GetVirtualQpcElapsed();
int64_t ComputeVirtualElapsed100Ns();
int64_t ComputeVirtualElapsed100NsAt(int64_t NowQpc);
int64_t GetBootUptime100Ns();
int64_t GetBootSystemTime100Ns();
int64_t GetVirtualInterruptTime100Ns();
int64_t GetVirtualSystemTime100Ns();
int64_t GetVirtualSystemTimeOffset100Ns();
void SetVirtualSystemTime100Ns(int64_t NewSysTime100Ns, int64_t* OutPreviousSysTime100Ns = nullptr);
void SetVirtualSystemTimeOffset100Ns(int64_t Offset100Ns);
uint32_t GetVirtualTimerResolution100Ns();
uint32_t SetVirtualTimerResolution100Ns(uint32_t Desired100Ns, bool SetResolution);
uint64_t GetVirtualTscHz();
int64_t GetVirtualQpcHz();
int64_t GetVirtualQpcCounter();
uint64_t GetVirtualTscBase();
uint64_t GetVirtualTscBaseAt(int64_t NowQpc);
uint64_t CommitMonotonicTsc(uint64_t CandidateTsc);
uint64_t ReadMonotonicVirtualTsc();
void AdvanceVirtualSleep100Ns(int64_t Delta100Ns);
int64_t GetVirtualSleepBias100Ns();
uint64_t GetLastIssuedVirtualTsc();
void RestoreSnapshotVirtualClockState(int64_t SleepBias100Ns, uint64_t LastIssuedTsc);
int64_t ReadKSystemTime(const volatile uint8_t* Slot);
void WriteKSystemTime(volatile uint8_t* Slot, int64_t Val);
void SetKusdFrozen(bool Frozen);
bool IsKusdFrozen();
DWORD WINAPI KusdUpdaterThread(LPVOID Param);

struct ScopedHostPauseTimer {
    ScopedHostPauseTimer() { BeginHostPauseScope(); }
    ~ScopedHostPauseTimer() { EndHostPauseScope(); }
    ScopedHostPauseTimer(const ScopedHostPauseTimer&) = delete;
    ScopedHostPauseTimer& operator=(const ScopedHostPauseTimer&) = delete;
};
