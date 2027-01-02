#pragma once

#include <atomic>
#include <cstdint>
#include <mutex>
#include <string>
#include <vector>
#include <windows.h>

#ifndef PAGE_SHIFT
#define PAGE_SHIFT 12
#endif

#ifndef PAGE_SIZE
#define PAGE_SIZE (1UL << PAGE_SHIFT)
#endif

namespace KevlarGlobal {
    inline std::string ExeDir;
    inline std::string OutDir;
    inline bool OfflineMode = true;
    inline bool DisableTpm = false;
    inline bool BatchMode = false;
    inline bool WatchDrvWrites = false;
    inline uint64_t WatchDrvLoRva = 0;
    inline uint64_t WatchDrvHiRva = 0;
    inline std::string CustomPdbCacheDir;
    inline unsigned int MaxSeconds = 0;
    inline unsigned long long MaxInsns = 0;
    inline unsigned int IoctlWaitTimeoutMs = 30000;
    inline std::string SummaryJsonPath;
    inline std::string ProfileJsonPath;
    inline std::string CiConfigJsonPath;
    inline std::string TimingModelJsonPath;
    inline std::string ProfileKstructPath;
    inline std::string DumpSysinfoPath;
    inline std::string SaveSnapshotDir;
    inline std::string LoadSnapshotDir;
    inline bool ResumeSnapshot = false;
    inline uint32_t BbRingCapacity = 0;
    inline std::string ReplayIoctlJsonPath;
    inline std::string HostProcName = "client_app.exe";
    inline std::wstring HostProcPathW = L"\\??\\C:\\Program Files\\App\\client_app.exe";
    inline std::string SaveSnapshotOnSymlinkDir;
    inline void (*OnSymlinkSnapshotFn)() = nullptr;
    inline std::atomic<bool> StopRequested{false};
    inline std::mutex StopReasonLock;
    namespace detail {
        inline std::string StopReasonValue = "completed";
    }
    inline void SetStopReason(const char* Reason) {
        std::lock_guard<std::mutex> Guard(StopReasonLock);
        detail::StopReasonValue = Reason ? Reason : "";
    }
    inline void SetStopReason(const std::string& Reason) {
        std::lock_guard<std::mutex> Guard(StopReasonLock);
        detail::StopReasonValue = Reason;
    }
    inline std::string GetStopReason() {
        std::lock_guard<std::mutex> Guard(StopReasonLock);
        return detail::StopReasonValue;
    }
    inline uint64_t SyntheticDebugPort = 0;
    inline uint16_t GdbPort = 0;
    inline bool TestDriverUnload = false;
    inline bool FastTcgMode = false;
    inline bool FastTcgExplicitOn = false;
    inline bool FastTcgExplicitOff = false;
    inline std::string RequestedBackend = "auto";
    inline std::string WhpInsnTrapsMode = "auto";
    inline std::string WhpNestedMode = "auto";
    inline bool UseWhpBackend = false;
    inline bool WhpAllowFallbackToUnicorn = true;
    inline bool HostStepSimdEnabled = false;
    inline bool HostCpuidPassthrough = false;
    inline uint32_t OverrideCpuCount = 0;

    struct PokeSpec {
        uint64_t Rva = 0;
        uint64_t Value = 0;
        uint8_t Width = 8; // 1, 2, 4, or 8 bytes little-endian
    };
    inline std::string AflBitmapPath;
    inline std::string CoverageOutPath;
    inline std::string CoverageBasePath;
    inline std::string WhpCovNodesPath;
    inline std::string WhpCovOutPath;
    inline std::vector<std::pair<uint64_t, uint64_t>> WhpCovRanges;
    inline std::string TraceOutPath;
    inline std::string CheckTracePath;
    inline std::vector<PokeSpec> PokeList;
    inline std::vector<uint64_t> WatchRvas;
    inline bool HasStopRva = false;
    inline uint64_t StopRva = 0;
    inline std::vector<std::wstring> PrecreateEvents;
    struct PrecreateSectionSpec {
        std::wstring NtPath;
        uint64_t Size = 0x10000ULL;
    };
    inline std::vector<PrecreateSectionSpec> PrecreateSections;

    inline uint32_t GetVirtualProcessorCount() {
        if (OverrideCpuCount >= 1u && OverrideCpuCount <= 64u)
            return OverrideCpuCount;
        static const uint32_t sHostCount = []() {
            SYSTEM_INFO Si = {};
            GetNativeSystemInfo(&Si);
            uint32_t Count = Si.dwNumberOfProcessors ? (uint32_t)Si.dwNumberOfProcessors : 4u;
            if (Count < 4u) Count = 4u;
            if (Count > 8u) Count = 8u;
            return Count;
        }();
        return sHostCount;
    }

    struct DriverSectionSpans {
        uint64_t TextStartRva = 0x1000ULL;
        uint64_t TextEndRva = 0x200000ULL;
        uint64_t DataStartRva = 0x200000ULL;
        uint64_t DataEndRva = 0x300000ULL;
        uint64_t ExtCodeStartRva = 0;
        uint64_t ExtCodeEndRva = 0;
        uint64_t IatStartRva = 0;
        uint64_t IatEndRva = 0;
        uint64_t ImageEndRva = 0x3000000ULL;
        uint64_t NtosRdataEndRva = 0xE2000ULL;
        uint64_t NtosPdataEndRva = 0x155000ULL;
    };
    inline DriverSectionSpans LayoutSpans;

    inline std::string GetImportDir() { return ExeDir; }
    inline std::string GetOutDir() { return OutDir.empty() ? ExeDir : OutDir; }
    inline std::string GetCacheDir() { return ExeDir + "pdb_cache\\"; }
}

static inline std::string GetHostWindowsDir() {
    char winDir[MAX_PATH]{};
    const UINT len = GetWindowsDirectoryA(winDir, MAX_PATH);
    std::string base = (len > 0 && len < MAX_PATH) ? std::string(winDir, len) : std::string("C:\\Windows");
    if (!base.empty() && base.back() != '\\') {
        base.push_back('\\');
    }
    return base;
}

static inline std::string GetHostSystem32FilePath(const char* fileName) {
    char sysDir[MAX_PATH]{};
    const UINT len = GetSystemDirectoryA(sysDir, MAX_PATH);
    std::string base = (len > 0 && len < MAX_PATH) ? std::string(sysDir, len) : std::string("C:\\Windows\\System32");
    if (!base.empty() && base.back() != '\\') {
        base.push_back('\\');
    }
    return fileName ? (base + fileName) : base;
}

static inline std::wstring GetHostSystem32FilePathW(const wchar_t* fileName) {
    wchar_t sysDir[MAX_PATH]{};
    const UINT len = GetSystemDirectoryW(sysDir, MAX_PATH);
    std::wstring base = (len > 0 && len < MAX_PATH) ? std::wstring(sysDir, len) : std::wstring(L"C:\\Windows\\System32");
    if (!base.empty() && base.back() != L'\\') {
        base.push_back(L'\\');
    }
    return fileName ? (base + fileName) : base;
}
