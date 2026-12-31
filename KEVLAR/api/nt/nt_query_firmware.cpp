#include "include/unaligned_io.h"
#include "nt_query.h"
#include "api/io/io_device.h"
#include "api/nt/nt_memory.h"
#include "api/ob/cm_callback.h"
#include "api/ob/ob_directory.h"
#include "api/ps/ps_process.h"
#include "core/registry/virtual_fs.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/unicorn_memory.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"

namespace {

std::mutex gBootEnvHookLock;
uint64_t gBootEnvUcAddr = 0;
void* gBootEnvLocalBuf = nullptr;
uint64_t gBootEnvCallerRva = 0;

std::mutex gCiHookLock;
uint64_t gCiUcAddr = 0;
void* gCiLocalBuf = nullptr;
uint64_t gCiCallerRva = 0;

const char* GetFirmwareTableProviderName(uint32_t sig) {
    switch (sig) {
    case 0x41445343: return "ACPI";
    case 0x534D4243: return "SMBIOS";
    case 0x534D5043: return "SMBIOS3";
    case 0x52464453: return "RAW";
    case 0x53444253: return "SBB_HV_";
    default: return "Unknown";
    }
}

} // namespace

namespace NtQueryDetail {

bool TryHandleSyntheticSysInfoQuery(
    uint32_t SystemInformationClass, uintptr_t SystemInformation,
    ULONG SystemInformationLength, PULONG ReturnLength,
    uintptr_t HostSysInfo, bool HostBufValid,
    uint64_t CallerRva, bool IsGuestVmProfile,
    uc_engine* Engine, NTSTATUS& OutStatus)
{
    auto HostRetLenRaw = (uintptr_t)UnicornMem::UcToHost((uint64_t)ReturnLength);
    ULONG ReportedRetLen = 0;
    bool HasReportedRetLen = false;
    auto WriteRetLen = [&](ULONG Val) {
        if ((uintptr_t)ReturnLength == 0) return;
        if (HostRetLenRaw) {
            *(PULONG)HostRetLenRaw = Val;
        } else if (Engine) {
            uc_mem_write(Engine, (uint64_t)ReturnLength, &Val, sizeof(ULONG));
        }
        ReportedRetLen = Val;
        HasReportedRetLen = true;
    };
    auto WriteBuf = [&](const uint8_t* Src, ULONG Len) {
        if (HostBufValid) {
            memcpy((void*)HostSysInfo, Src, Len);
        } else if (Engine) {
            uc_mem_write(Engine, SystemInformation, Src, Len);
        }
    };
    auto ReadBuf = [&](uint8_t* Dst, ULONG Len) {
        if (HostBufValid) {
            memcpy(Dst, (void*)HostSysInfo, Len);
        } else if (Engine) {
            uc_mem_read(Engine, SystemInformation, Dst, Len);
        }
    };

    uint8_t FakeOutBuf[0x200] = {};
    const uint32_t ProcCount = KevlarGlobal::GetVirtualProcessorCount();
    const uint64_t Affinity = (ProcCount >= 64u) ? ~0ULL : ((1ULL << ProcCount) - 1ULL);

    if (SystemInformationClass == 0x00 || SystemInformationClass == 0x3E) { // SystemBasicInformation
        constexpr ULONG kReq = 64u;
        WriteRetLen(kReq);
        if (SystemInformationLength != kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteLe<uint32_t>(FakeOutBuf + 0x04, static_cast<uint32_t>(156250u));     // TimerResolution (15.625 ms)
        WriteLe<uint32_t>(FakeOutBuf + 0x08, static_cast<uint32_t>(0x1000u));     // PageSize
        WriteLe<uint32_t>(FakeOutBuf + 0x0C, static_cast<uint32_t>(0x00400000u)); // NumberOfPhysicalPages (16 GB)
        WriteLe<uint32_t>(FakeOutBuf + 0x10, static_cast<uint32_t>(1u));          // LowestPhysicalPageNumber
        WriteLe<uint32_t>(FakeOutBuf + 0x14, static_cast<uint32_t>(0x004AFFFFu)); // HighestPhysicalPageNumber
        WriteLe<uint32_t>(FakeOutBuf + 0x18, static_cast<uint32_t>(0x10000u));    // AllocationGranularity
        WriteLe<uint64_t>(FakeOutBuf + 0x20, static_cast<uint64_t>(0x0000000000010000ULL));
        WriteLe<uint64_t>(FakeOutBuf + 0x28, static_cast<uint64_t>(0x00007FFFFFFEFFFFULL));
        WriteLe<uint64_t>(FakeOutBuf + 0x30, static_cast<uint64_t>(Affinity));
        FakeOutBuf[0x38] = (uint8_t)ProcCount;
        WriteBuf(FakeOutBuf, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x01 || SystemInformationClass == 0x3F) { // SystemProcessorInformation
        constexpr ULONG kReq = 12u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteLe<uint16_t>(FakeOutBuf + 0x00, static_cast<uint16_t>(9u)); // PROCESSOR_ARCHITECTURE_AMD64
        WriteLe<uint16_t>(FakeOutBuf + 0x02, static_cast<uint16_t>(6u));
        WriteLe<uint16_t>(FakeOutBuf + 0x04, static_cast<uint16_t>(0xB701u));
        WriteLe<uint16_t>(FakeOutBuf + 0x06, static_cast<uint16_t>((uint16_t)ProcCount));
        WriteLe<uint32_t>(FakeOutBuf + 0x08, static_cast<uint32_t>(0x2FFFBFFFu));
        WriteBuf(FakeOutBuf, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x02) { // SystemPerformanceInformation
        constexpr ULONG kFull = 376u;
        constexpr ULONG kMin = 312u;
        if (SystemInformationLength < kMin || SystemInformation == 0) {
            WriteRetLen(kFull);
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        ULONG CopyLen = (SystemInformationLength < kFull) ? SystemInformationLength : kFull;
        int64_t Elapsed = ComputeVirtualElapsed100Ns();
        WriteLe<int64_t>(FakeOutBuf + 0x00, static_cast<int64_t>(Elapsed * (int64_t)ProcCount));
        WriteLe<uint32_t>(FakeOutBuf + 0x20, static_cast<uint32_t>(0x00300000u));
        WriteLe<uint32_t>(FakeOutBuf + 0x24, static_cast<uint32_t>(0x00100000u));
        WriteLe<uint32_t>(FakeOutBuf + 0x28, static_cast<uint32_t>(0x00500000u));
        WriteRetLen(CopyLen);
        WriteBuf(FakeOutBuf, CopyLen);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x03) { // SystemTimeOfDayInformation
        constexpr ULONG kMax = 48u;
        if (SystemInformationLength > kMax) {
            WriteRetLen(kMax);
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        if (SystemInformationLength == 0) {
            WriteRetLen(0);
            OutStatus = 0;
            return true;
        }
        if (SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000005L;
            return true;
        }
        WriteLe<int64_t>(FakeOutBuf + 0x00, static_cast<int64_t>(GetBootSystemTime100Ns()));
        WriteLe<int64_t>(FakeOutBuf + 0x08, static_cast<int64_t>(GetVirtualSystemTime100Ns()));
        WriteRetLen(SystemInformationLength);
        WriteBuf(FakeOutBuf, SystemInformationLength);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x05 || SystemInformationClass == 0x35 ||
        SystemInformationClass == 0x39 || SystemInformationClass == 0x94) {
        ULONG RetLen = 0;
        OutStatus = HandleSyntheticSystemProcessInfo(
            SystemInformation, SystemInformationLength, HostSysInfo, HostBufValid, Engine, RetLen);
        WriteRetLen(RetLen);
        return true;
    }

    if (SystemInformationClass == 0x07) { // SystemDeviceInformation
        constexpr ULONG kReq = 24u;
        WriteRetLen(kReq);
        if (SystemInformationLength != kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteLe<uint32_t>(FakeOutBuf + 0x00, static_cast<uint32_t>(1u)); // NumberOfDisks
        WriteBuf(FakeOutBuf, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x08) { // SystemProcessorPerformanceInformation
        ULONG FullBytes = 48u * ProcCount;
        if (SystemInformationLength < 48u || SystemInformation == 0) {
            WriteRetLen(FullBytes);
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        ULONG FillCount = SystemInformationLength / 48u;
        if (FillCount > ProcCount) FillCount = ProcCount;
        ULONG OutBytes = FillCount * 48u;
        WriteRetLen(OutBytes);
        std::vector<uint8_t> PerfBuf(OutBytes, 0);
        int64_t Elapsed = ComputeVirtualElapsed100Ns();
        if (Elapsed < 100000LL) Elapsed = 100000LL;
        for (ULONG C = 0; C < FillCount; ++C) {
            uint8_t* Slot = PerfBuf.data() + C * 48u;
            WriteLe<int64_t>(Slot + 0x00, static_cast<int64_t>((Elapsed * 3) / 4)); // IdleTime
            WriteLe<int64_t>(Slot + 0x08, static_cast<int64_t>(Elapsed));           // KernelTime (includes IdleTime on Windows)
            WriteLe<int64_t>(Slot + 0x10, static_cast<int64_t>(Elapsed / 8));       // UserTime
            WriteLe<int64_t>(Slot + 0x18, static_cast<int64_t>(Elapsed / 64));      // DpcTime
            WriteLe<int64_t>(Slot + 0x20, static_cast<int64_t>(Elapsed / 128));     // InterruptTime
            WriteLe<uint32_t>(Slot + 0x28, static_cast<uint32_t>(1024u + C * 37u));  // InterruptCount
        }
        WriteBuf(PerfBuf.data(), OutBytes);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x09) { // SystemFlagsInformation (NtGlobalFlag)
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (SystemInformationLength != kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        uint32_t Flags = 0;
        WriteBuf((const uint8_t*)&Flags, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x16 || SystemInformationClass == 0x42) { // SystemPoolTagInformation / SystemBigPoolInformation
        ULONG MinHdr = (SystemInformationClass == 0x16) ? 48u : 32u;
        WriteRetLen(MinHdr);
        if (SystemInformationLength < MinHdr || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteBuf(FakeOutBuf, MinHdr);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x23) { // SystemKernelDebuggerInformation
        ULONG RequiredSize = 2;
        WriteRetLen(RequiredSize);
        if (SystemInformationLength < RequiredSize || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        uint8_t KdInfo[2] = { 0, 1 }; // KernelDebuggerEnabled = FALSE, KernelDebuggerNotPresent = TRUE
        WriteBuf(KdInfo, RequiredSize);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x49) { // SystemLogicalProcessorInformation
        constexpr ULONG kReq = 64u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteLe<uint64_t>(FakeOutBuf + 0x00, static_cast<uint64_t>(Affinity)); // ProcessorMask
        WriteLe<uint32_t>(FakeOutBuf + 0x08, static_cast<uint32_t>(0u));       // RelationProcessorCore
        FakeOutBuf[0x10] = 1u;                      // Flags = LTP_PC_SMT
        WriteLe<uint64_t>(FakeOutBuf + 0x20, static_cast<uint64_t>(Affinity)); // ProcessorMask
        WriteLe<uint32_t>(FakeOutBuf + 0x28, static_cast<uint32_t>(1u));       // RelationNumaNode
        WriteLe<uint32_t>(FakeOutBuf + 0x30, static_cast<uint32_t>(0u));       // NodeNumber = 0
        WriteBuf(FakeOutBuf, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x4C) { // SystemFirmwareTableInformation
        ULONG RetLen = 0;
        OutStatus = HandleSyntheticFirmwareTableInfo(
            SystemInformation, SystemInformationLength, HostSysInfo, HostBufValid,
            CallerRva, IsGuestVmProfile, Engine, RetLen);
        WriteRetLen(RetLen);
        return true;
    }

    if (SystemInformationClass == 0x69) { // SystemProcessorBrandString
        constexpr ULONG kReq = 49u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        const auto Prof = KevlarTelemetry::GetProfileSnapshot();
        std::string Brand = !Prof.CpuBrand.empty()
            ? Prof.CpuBrand
            : "13th Gen Intel(R) Core(TM) i7-13700K";
        char BrandBuf[49] = {};
        strncpy(BrandBuf, Brand.c_str(), 48);
        WriteBuf((const uint8_t*)BrandBuf, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x95) { // SystemKernelDebuggerInformationEx (3 BOOLEANs: Allowed, Enabled, Present)
        constexpr ULONG kReq = 3u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        uint8_t KdInfoEx[3] = { 0, 0, 0 };
        WriteBuf(KdInfoEx, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0xA2) { // SystemTrustedPlatformModuleInformation
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        uint32_t TpmFlags = KevlarGlobal::DisableTpm ? 0u : 1u;
        WriteBuf((const uint8_t*)&TpmFlags, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0xA3) { // SystemKernelDebuggerFlags
        constexpr ULONG kReq = 1u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        uint8_t KdFlags = 0u;
        WriteBuf(&KdFlags, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0xA5) { // SystemIsolatedUserModeInformation (16 bytes)
        constexpr ULONG kReq = 16u;
        WriteRetLen(kReq);
        if (SystemInformationLength != kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteBuf(FakeOutBuf, kReq);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0xC4 || SystemInformationClass == 0xC9) {
        ULONG Req = (SystemInformationClass == 0xC4) ? 4u : 8u;
        WriteRetLen(Req);
        if (SystemInformationLength < Req || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004L;
            return true;
        }
        WriteBuf(FakeOutBuf, Req);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x10) {
        ULONG RequiredSize = sizeof(ULONG);
        WriteRetLen(RequiredSize);
        if (SystemInformationLength < RequiredSize) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        if (HostBufValid) *(ULONG*)HostSysInfo = 0;
        else if (Engine) { ULONG Zero = 0; uc_mem_write(Engine, SystemInformation, &Zero, sizeof(ULONG)); }
        Logger::Log("  {YEL}NtQuerySystemInformation class={WHT}0x10 {YEL}-> fake empty (0 handles) {YEL}caller=drv+0x%llx{RESET}\n", CallerRva);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x40) {
        ULONG RequiredSize = sizeof(ULONG) + sizeof(ULONG);
        WriteRetLen(RequiredSize);
        if (SystemInformationLength < RequiredSize) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        if (HostBufValid) memset((void*)HostSysInfo, 0, RequiredSize);
        else if (Engine) { uint8_t ZeroBuf[8] = {}; uc_mem_write(Engine, SystemInformation, ZeroBuf, RequiredSize); }
        Logger::Log("  {YEL}NtQuerySystemInformation class={WHT}0x40 {YEL}-> fake empty {YEL}caller=drv+0x%llx{RESET}\n", CallerRva);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x5A) {
        ULONG RequiredSize = 0x20;
        WriteRetLen(RequiredSize);
        if (SystemInformationLength < RequiredSize) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        uint64_t FakeBootEnvBufAddr = 0xFFFFF80200180000ULL;
        {
            std::lock_guard<std::mutex> lk(gBootEnvHookLock);
            gBootEnvUcAddr = FakeBootEnvBufAddr;
            gBootEnvLocalBuf = (void*)0xFFFFF80200180000ULL;
            gBootEnvCallerRva = CallerRva;
        }
        WriteLe<uint32_t>(FakeOutBuf + 0x00, static_cast<uint32_t>(0x5A3F9EB2));
        WriteLe<uint32_t>(FakeOutBuf + 0x04, static_cast<uint32_t>(0x428B4E1D));
        WriteLe<uint32_t>(FakeOutBuf + 0x08, static_cast<uint32_t>(0x5FB8A42C));
        WriteLe<uint32_t>(FakeOutBuf + 0x0C, static_cast<uint32_t>(0x45678B1F));
        WriteLe<uint32_t>(FakeOutBuf + 0x10, static_cast<uint32_t>(0x02));
        WriteLe<uint64_t>(FakeOutBuf + 0x18, static_cast<uint64_t>(0x0000000000000001ULL));
        WriteBuf(FakeOutBuf, 0x20);
        Logger::Log("  {MAG}NtQuerySystemInformation class={WHT}0x5A{MAG} -> UEFI(2) BootFlags=0x1 {MAG}caller=drv+0x%llx{RESET}\n", CallerRva);
        if (DIAG_IS_ENABLED()) {
            BootEnvReadEvent Ev = {};
            Ev.Base.Sequence = DIAG_SEQ; Ev.Base.AccessType = ACCESS_API;
            Ev.BufferAddr = SystemInformation; Ev.BufferLen = SystemInformationLength;
            Ev.Status = 0; Ev.FirmwareType = 2; Ev.BootFlags = 1;
            DIAG_BOOTENV_READ(Ev);
        }
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x91) { // SystemSecureBootInformation (exact 2 bytes)
        constexpr ULONG kReq = 2u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        FakeOutBuf[0] = 1; // SecureBootEnabled
        FakeOutBuf[1] = 1; // SecureBootCapable
        WriteBuf(FakeOutBuf, kReq);
        Logger::Log("  {MAG}NtQuerySystemInformation class={WHT}0x91{MAG} -> SecureBootEnabled=1 Capable=1 {MAG}caller=drv+0x%llx{RESET}\n", CallerRva);
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0xC5) {
        ULONG RequiredSize = sizeof(uint64_t);
        WriteRetLen(RequiredSize);
        if (SystemInformationLength < RequiredSize) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        uint64_t SharedPageVa = HYPERVISOR_SHARED_PAGE_BASE_UC;
        WriteBuf((const uint8_t*)&SharedPageVa, sizeof(uint64_t));
        Logger::Log("  {MAG}NtQuerySystemInformation class={WHT}0xC5{MAG} -> SharedPage=0x%llx {MAG}caller=drv+0x%llx{RESET}\n", SharedPageVa, CallerRva);
        if (DIAG_IS_ENABLED()) {
            HvspReadEvent Ev = {};
            Ev.Base.Sequence = DIAG_SEQ; Ev.Base.AccessType = ACCESS_API;
            Ev.Address = SharedPageVa; Ev.Offset = 0; Ev.Size = 8; Ev.Value = SharedPageVa;
            strncpy(Ev.FieldName, "HypervisorSharedUserVa", sizeof(Ev.FieldName) - 1);
            DIAG_HVSP_READ(Ev);
        }
        OutStatus = 0;
        return true;
    }

    if (SystemInformationClass == 0x67) { // SystemCodeIntegrityInformation (exact 8 bytes)
        constexpr ULONG kReq = 8u;
        WriteRetLen(kReq);
        if (SystemInformationLength < kReq || SystemInformation == 0) {
            OutStatus = (NTSTATUS)0xC0000004;
            return true;
        }
        WriteLe<uint32_t>(FakeOutBuf + 0x00, static_cast<uint32_t>(8u));
        WriteLe<uint32_t>(FakeOutBuf + 0x04, static_cast<uint32_t>(0x00000401u));
        WriteBuf(FakeOutBuf, kReq);
        Logger::Log("  {MAG}NtQuerySystemInformation class={WHT}0x67{MAG} -> CodeIntegrityOptions=0x00000401 {MAG}caller=drv+0x%llx{RESET}\n", CallerRva);
        OutStatus = 0;
        return true;
    }

    return false;
}

} // namespace NtQueryDetail

NTSTATUS h_NtQueryInformationFile(HANDLE FileHandle, PVOID IoStatusBlock, PVOID FileInformation, ULONG Length,
    FILE_INFORMATION_CLASS FileInformationClass) {
    Logger::Log("  {GRY}QueryInformationFile class {WHT}%08x{RESET}\n", FileInformationClass);
    auto* HostIsb = (_IO_STATUS_BLOCK*)UcPtr(IoStatusBlock);
    auto* HostInfo = (uint8_t*)UcPtr(FileInformation);

    uint64_t DevUc = 0, FoUc = 0;
    if (DeviceTracker::LookupGuestDeviceHandle(FileHandle, DevUc, FoUc)) {
        const ULONG Cls = (ULONG)FileInformationClass;
        NTSTATUS St = (NTSTATUS)0xC0000003L; // STATUS_INVALID_INFO_CLASS
        ULONG_PTR InfoBytes = 0;
        if (Cls == 5u /*FileStandardInformation*/) {
            if (Length < 24u || !HostInfo) {
                St = HostInfo ? (NTSTATUS)0xC0000004L : STATUS_INVALID_PARAMETER;
            } else {
                memset(HostInfo, 0, 24u);
                WriteLe<ULONG>(HostInfo + 16, static_cast<ULONG>(1u)); // NumberOfLinks
                St = STATUS_SUCCESS;
                InfoBytes = 24u;
            }
        } else if (Cls == 14u /*FilePositionInformation*/) {
            if (Length < 8u || !HostInfo) {
                St = HostInfo ? (NTSTATUS)0xC0000004L : STATUS_INVALID_PARAMETER;
            } else {
                LONGLONG Pos = 0;
                if (const auto* HostFo = FoUc ? (const _FILE_OBJECT*)UnicornMem::UcToHost(FoUc) : nullptr) {
                    Pos = HostFo->CurrentByteOffset.QuadPart;
                }
                *(LONGLONG*)HostInfo = Pos;
                St = STATUS_SUCCESS;
                InfoBytes = 8u;
            }
        } else if (Cls == 9u /*FileNameInformation*/) {
            std::wstring DevName;
            {
                std::lock_guard<std::mutex> Guard(DeviceTracker::DeviceLock);
                for (const auto& D : DeviceTracker::Devices) {
                    if (D.UcAddr == DevUc && !D.DeviceName.empty()) {
                        DevName = D.DeviceName;
                        break;
                    }
                }
            }
            if (DevName.empty()) DevName = L"\\Device\\Unknown";
            ULONG NameBytes = (ULONG)(DevName.size() * sizeof(wchar_t));
            ULONG Req = 4u + NameBytes;
            if (Length < Req || !HostInfo) {
                if (HostInfo && Length >= 4u) *(ULONG*)HostInfo = NameBytes;
                St = (NTSTATUS)0x80000005L; // STATUS_BUFFER_OVERFLOW
                InfoBytes = Length >= 4u ? Length : 0;
            } else {
                *(ULONG*)HostInfo = NameBytes;
                memcpy(HostInfo + 4u, DevName.data(), NameBytes);
                St = STATUS_SUCCESS;
                InfoBytes = Req;
            }
        }
        if (HostIsb) {
            HostIsb->Status = St;
            HostIsb->Information = InfoBytes;
        }
        return St;
    }

    FileHandle = VirtualFs::ResolveVfsHandle(FileHandle);
    return __NtRoutine("NtQueryInformationFile", FileHandle, HostIsb, HostInfo, Length, FileInformationClass);
}

NTSTATUS h_ZwQueryValueKey(HANDLE KeyHandle, PUNICODE_STRING ValueName, KEY_VALUE_INFORMATION_CLASS KeyValueInformationClass, PVOID KeyValueInformation,
    ULONG Length, PULONG ResultLength) {
    auto HostValName = UcPtr(ValueName);
    if (!HostValName) return (NTSTATUS)0xC000000D;
    UNICODE_STRING LocalValName = *HostValName;
    LocalValName.Buffer = UcPtr(LocalValName.Buffer);
    auto HostKvi = UcPtr(KeyValueInformation);
    auto HostResLen = UcPtr(ResultLength);

    const auto ActiveProf = KevlarTelemetry::GetProfileSnapshot();
    const bool IsGuestVmProfile = (ActiveProf.Loaded && ActiveProf.HypervisorPresent && ActiveProf.HypervisorVendor != "Microsoft Hv");
    if (!IsGuestVmProfile && LocalValName.Buffer && LocalValName.Length > 0) {
        std::wstring ValNameStr(LocalValName.Buffer, LocalValName.Length / sizeof(wchar_t));
        if (_wcsicmp(ValNameStr.c_str(), L"SystemStartOptions") == 0) {
            static const wchar_t CleanOpts[] = L" NOEXECUTE=OPTIN  FVEBOOT=2666496";
            Logger::Log("{GRN}\tNtQueryValueKey: SystemStartOptions -> spoofed clean (no TESTSIGNING){RESET}\n");
            return NtQueryDetail::FormatRegistryValueInfo(
                (uint32_t)KeyValueInformationClass, ValNameStr, 1u,
                (const uint8_t*)CleanOpts, (ULONG)sizeof(CleanOpts),
                HostKvi, KeyValueInformation != nullptr, Length, HostResLen);
        }
    }

    std::wstring OverlayRegPath;
    const bool IsPureVReg = VRegHandleManager::IsVRegHandle(KeyHandle);
    if (IsPureVReg) {
        OverlayRegPath = VRegHandleManager::GetPath(KeyHandle);
    } else {
        OverlayRegPath = VRegHandleManager::GetTrackedHostPath(KeyHandle);
    }
    std::wstring QueryValName = (LocalValName.Buffer && LocalValName.Length > 0)
        ? std::wstring(LocalValName.Buffer, LocalValName.Length / sizeof(wchar_t))
        : L"";
    std::wstring QueryNtKeyPath = OverlayRegPath.empty() ? L"" : VirtualReg::LocalRegPathToNtPath(OverlayRegPath);
    auto CmPre = CmCallbackManager::NotifyPreQueryValueKey(
        KeyHandle, QueryNtKeyPath, QueryValName, (ULONG)KeyValueInformationClass,
        (uint64_t)KeyValueInformation, Length, (uint64_t)ResultLength);
    if (CmPre.ShouldAbort()) return CmPre.Status;

    if (!OverlayRegPath.empty()) {
        std::wstring ValNameStr = QueryValName;
        if (_wcsicmp(ValNameStr.c_str(), L"(Default)") == 0) ValNameStr.clear();
        if (VirtualReg::IsValueDeleted(OverlayRegPath, ValNameStr.c_str())) {
            Logger::Log("{YEL}\tVReg: value deleted: %ls\\%ls{RESET}\n", OverlayRegPath.c_str(), ValNameStr.c_str());
            return CmCallbackManager::NotifyPostQueryValueKey(CmPre, (NTSTATUS)0xC0000034);
        }
        ULONG StoredType = 0, StoredDataSize = 0;
        std::vector<BYTE> TempData(4096, 0);
        bool FoundInVReg = VirtualReg::ReadValueRaw(OverlayRegPath, ValNameStr.c_str(), &StoredType, TempData.data(), (ULONG)TempData.size(), &StoredDataSize);
        if (FoundInVReg && StoredDataSize > TempData.size()) {
            TempData.assign(StoredDataSize, 0);
            FoundInVReg = VirtualReg::ReadValueRaw(OverlayRegPath, ValNameStr.c_str(), &StoredType, TempData.data(), (ULONG)TempData.size(), &StoredDataSize);
        }
        if (FoundInVReg) {
            Logger::Log("{GRN}\tVReg: read %ls\\%ls type=%d size=%d{RESET}\n", OverlayRegPath.c_str(), ValNameStr.c_str(), StoredType, StoredDataSize);
            NTSTATUS FmtSt = NtQueryDetail::FormatRegistryValueInfo(
                (uint32_t)KeyValueInformationClass, ValNameStr, StoredType,
                StoredDataSize > 0 ? TempData.data() : nullptr, StoredDataSize,
                HostKvi, KeyValueInformation != nullptr, Length, HostResLen);
            return CmCallbackManager::NotifyPostQueryValueKey(CmPre, FmtSt);
        }
        if (IsPureVReg) {
            // If this pure VReg handle (e.g. from ZwCreateKey) corresponds to an existing host key and is not
            // deleted or TPM-disabled, allow read-only host fallback for unmodified sibling values.
            std::wstring VRoot = VirtualFs::GetVregRoot();
            std::wstring NtKeyPath;
            if (!VRoot.empty() && OverlayRegPath.size() > VRoot.size() &&
                _wcsnicmp(OverlayRegPath.c_str(), VRoot.c_str(), VRoot.size()) == 0 &&
                !VirtualReg::IsKeyDeleted(OverlayRegPath)) {
                std::wstring Sub = OverlayRegPath.substr(VRoot.size());
                if (_wcsnicmp(Sub.c_str(), L"HKEY_LOCAL_MACHINE\\", 19) == 0) {
                    NtKeyPath = L"\\Registry\\Machine\\" + Sub.substr(19);
                } else if (_wcsnicmp(Sub.c_str(), L"HKEY_USERS\\", 11) == 0) {
                    NtKeyPath = L"\\Registry\\User\\" + Sub.substr(11);
                }
            }
            if (!NtKeyPath.empty() && !(KevlarGlobal::DisableTpm &&
                (_wcsnicmp(NtKeyPath.c_str(), L"\\Registry\\Machine\\System\\CurrentControlSet\\Services\\TPM", 55) == 0 ||
                 _wcsnicmp(NtKeyPath.c_str(), L"\\Registry\\Machine\\System\\ControlSet001\\Services\\TPM", 51) == 0))) {
                UNICODE_STRING TmpUs = {};
                TmpUs.Buffer = (PWSTR)NtKeyPath.c_str();
                TmpUs.Length = (USHORT)(NtKeyPath.size() * sizeof(wchar_t));
                TmpUs.MaximumLength = (USHORT)((NtKeyPath.size() + 1) * sizeof(wchar_t));
                OBJECT_ATTRIBUTES TmpOa = {};
                TmpOa.Length = sizeof(OBJECT_ATTRIBUTES);
                TmpOa.Attributes = 0x40; // OBJ_CASE_INSENSITIVE
                TmpOa.ObjectName = &TmpUs;
                HANDLE TmpHostKey = nullptr;
                if (__NtRoutine("NtOpenKey", &TmpHostKey, (ACCESS_MASK)KEY_READ, &TmpOa) == 0 && TmpHostKey) {
                    NTSTATUS HostSt = __NtRoutine("NtQueryValueKey", TmpHostKey, &LocalValName, KeyValueInformationClass, HostKvi, Length, HostResLen);
                    __NtRoutine("NtClose", TmpHostKey);
                    return CmCallbackManager::NotifyPostQueryValueKey(CmPre, HostSt);
                }
            }
            Logger::Log("{YEL}\tVReg: value not found: %ls\\%ls{RESET}\n", OverlayRegPath.c_str(), ValNameStr.c_str());
            return CmCallbackManager::NotifyPostQueryValueKey(CmPre, (NTSTATUS)0xC0000034);
        }
    }

    auto ret = __NtRoutine("NtQueryValueKey", KeyHandle, &LocalValName, KeyValueInformationClass, HostKvi, Length, HostResLen);
    if (ret == 0 && ActiveProf.Loaded && !IsGuestVmProfile && HostKvi) {
        ULONG ValType = 0, DataLen = 0;
        BYTE* DataPtr = nullptr;
        BYTE* Out = (BYTE*)HostKvi;
        if (KeyValueInformationClass == KeyValuePartialInformation && Length >= 12) {
            ValType = ReadLe<ULONG>(Out + 4); DataLen = ReadLe<ULONG>(Out + 8);
            if (DataLen <= Length - 12) DataPtr = Out + 12;
        } else if (KeyValueInformationClass == KeyValueFullInformation && Length >= 20) {
            ValType = ReadLe<ULONG>(Out + 4);
            ULONG DataOff = ReadLe<ULONG>(Out + 8);
            DataLen = ReadLe<ULONG>(Out + 12);
            if (DataOff < Length && DataLen <= Length - DataOff) DataPtr = Out + DataOff;
        }
        if ((ValType == 1 || ValType == 2 || ValType == 7) && DataPtr && DataLen >= 8) {
            auto SanitizeWideToken = [](wchar_t* Buf, size_t CharLen, const wchar_t* Needle, const wchar_t* Repl) {
                size_t TokLen = wcslen(Needle);
                if (CharLen < TokLen) return;
                for (size_t I = 0; I <= CharLen - TokLen; I++) {
                    if (_wcsnicmp(Buf + I, Needle, TokLen) == 0) memcpy(Buf + I, Repl, TokLen * sizeof(wchar_t));
                }
            };
            wchar_t* WBuf = (wchar_t*)DataPtr;
            size_t WChars = DataLen / sizeof(wchar_t);
            SanitizeWideToken(WBuf, WChars, L"vmware", L"MSI   ");
            SanitizeWideToken(WBuf, WChars, L"15ad", L"1022");
            SanitizeWideToken(WBuf, WChars, L"vbox", L"NVME");
            SanitizeWideToken(WBuf, WChars, L"qemu", L"NVME");
        }
    }
    return CmCallbackManager::NotifyPostQueryValueKey(CmPre, ret);
}

NTSTATUS h_ZwQueryFullAttributesFile(OBJECT_ATTRIBUTES* ObjectAttributes, PFILE_NETWORK_OPEN_INFORMATION FileInformation) {
    OBJECT_ATTRIBUTES LocalOa; UNICODE_STRING LocalName;
    TranslateObjAttr(ObjectAttributes, LocalOa, LocalName);
    auto HostFileInfo = FileInformation ? UcPtr(FileInformation) : nullptr;
    if (!HostFileInfo)
        return STATUS_INVALID_PARAMETER;

    std::wstring RootedPath;
    NTSTATUS RootSt = ObjectDirectoryManager::ResolveRootedNtPath(ObjectAttributes, RootedPath, nullptr);
    if (RootSt < 0) return RootSt;
    if (!RootedPath.empty()) {
        LocalName.Buffer = (PWSTR)RootedPath.c_str();
        LocalName.Length = (USHORT)(RootedPath.size() * sizeof(wchar_t));
        LocalName.MaximumLength = (USHORT)(LocalName.Length + sizeof(wchar_t));
        LocalOa.ObjectName = &LocalName;
    }

    const wchar_t* PathStr = LocalOa.ObjectName ? LocalOa.ObjectName->Buffer : nullptr;
    bool VfsRejected = false;
    std::wstring LocalPath = PathStr ? VirtualFs::NtPathToLocalW(PathStr, &VfsRejected) : L"";
    if (VfsRejected) {
        return (NTSTATUS)0xC0000039L; // STATUS_OBJECT_PATH_INVALID
    }
    auto FillNetOpenInfo = [&](const WIN32_FILE_ATTRIBUTE_DATA& Fad) {
        memset(HostFileInfo, 0, sizeof(FILE_NETWORK_OPEN_INFORMATION));
        HostFileInfo->CreationTime.LowPart = Fad.ftCreationTime.dwLowDateTime;
        HostFileInfo->CreationTime.HighPart = Fad.ftCreationTime.dwHighDateTime;
        HostFileInfo->LastAccessTime.LowPart = Fad.ftLastAccessTime.dwLowDateTime;
        HostFileInfo->LastAccessTime.HighPart = Fad.ftLastAccessTime.dwHighDateTime;
        HostFileInfo->LastWriteTime.LowPart = Fad.ftLastWriteTime.dwLowDateTime;
        HostFileInfo->LastWriteTime.HighPart = Fad.ftLastWriteTime.dwHighDateTime;
        HostFileInfo->ChangeTime = HostFileInfo->LastWriteTime;
        HostFileInfo->EndOfFile.LowPart = Fad.nFileSizeLow;
        HostFileInfo->EndOfFile.HighPart = Fad.nFileSizeHigh;
        HostFileInfo->AllocationSize = HostFileInfo->EndOfFile;
        HostFileInfo->FileAttributes = Fad.dwFileAttributes;
    };

    if (!LocalPath.empty() && VirtualFs::LocalExists(LocalPath)) {
        WIN32_FILE_ATTRIBUTE_DATA Fad = {};
        if (GetFileAttributesExW(LocalPath.c_str(), GetFileExInfoStandard, &Fad)) {
            FillNetOpenInfo(Fad);
            Logger::Log("{GRN}\tVFS: QueryFullAttrs found %ls{RESET}\n", LocalPath.c_str());
            return 0;
        }
    }

    auto Ret = __NtRoutine("NtQueryFullAttributesFile", &LocalOa, HostFileInfo);
    if (Ret == (NTSTATUS)0xC0000034) {
        OBJECT_ATTRIBUTES AliasOa = LocalOa;
        UNICODE_STRING AliasName = LocalName;
        std::wstring AliasStorage;
        if (RewriteDumpMiniportAlias(AliasOa, AliasName, AliasStorage)) {
            Ret = __NtRoutine("NtQueryFullAttributesFile", &AliasOa, HostFileInfo);
            Logger::Log("{GRN}\tAlias QueryFullAttrs %ls -> %ls : %08x{RESET}\n",
                PathStr ? PathStr : L"(null)", AliasStorage.c_str(), Ret);
            return Ret;
        }
        const std::string DrvPath = KevlarTelemetry::GetDriverPathSnapshot();
        if (PathStr && HostFileInfo && !DrvPath.empty()) {
            int WideLen = MultiByteToWideChar(CP_UTF8, 0, DrvPath.c_str(), -1, nullptr, 0);
            if (WideLen <= 1) WideLen = MultiByteToWideChar(CP_ACP, 0, DrvPath.c_str(), -1, nullptr, 0);
            if (WideLen > 1) {
                std::wstring WideDrvPath(WideLen - 1, L'\0');
                if (MultiByteToWideChar(CP_UTF8, 0, DrvPath.c_str(), -1, &WideDrvPath[0], WideLen) > 0 ||
                    MultiByteToWideChar(CP_ACP, 0, DrvPath.c_str(), -1, &WideDrvPath[0], WideLen) > 0) {
                    size_t Slash = WideDrvPath.find_last_of(L"\\/");
                    std::wstring BaseName = (Slash != std::wstring::npos) ? WideDrvPath.substr(Slash + 1) : WideDrvPath;
                    std::wstring ReqPath(PathStr);
                    if (!BaseName.empty() && ReqPath.size() > BaseName.size()) {
                        wchar_t Sep = ReqPath[ReqPath.size() - BaseName.size() - 1];
                        if ((Sep == L'\\' || Sep == L'/') &&
                            _wcsicmp(ReqPath.c_str() + (ReqPath.size() - BaseName.size()), BaseName.c_str()) == 0) {
                            WIN32_FILE_ATTRIBUTE_DATA Fad = {};
                            if (GetFileAttributesExW(WideDrvPath.c_str(), GetFileExInfoStandard, &Fad)) {
                                FillNetOpenInfo(Fad);
                                Logger::Log("{GRN}\tPreserved driver QueryFullAttrs: %ls{RESET}\n", WideDrvPath.c_str());
                                return 0;
                            }
                        }
                    }
                }
            }
        }
    }
    Logger::Log("{CYN}\tQuerying information for %ls : %08x{RESET}\n", PathStr ? PathStr : L"(null)", Ret);
    return Ret;
}

NTSTATUS h_ZwQueryVirtualMemory(
    HANDLE ProcessHandle, void* BaseAddress, uint32_t MemInfoClass,
    void* MemInfo, uint64_t MemInfoLength, uint64_t* ReturnLength)
{
    auto HostInfo = UcPtr(MemInfo);
    auto HostRetLen = UcPtr(ReturnLength);
    Logger::Log("{BLU}\tZwQueryVirtualMemory: handle=%p base=%p class=%u{RESET}\n",
        ProcessHandle, BaseAddress, MemInfoClass);

    uint64_t RawH = (uint64_t)(uintptr_t)ProcessHandle;
    bool IsValidProc = (RawH == ~0ULL || RawH == 0xFFFFFFFFULL || LookupSyntheticProcessByHandle(ProcessHandle) != 0);
    if (!IsValidProc) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }
    if (MemInfoClass == 2u /*MemoryMappedFilenameInformation*/) {
        uint64_t QueryVa = (uint64_t)BaseAddress;
        std::wstring ImgPath;
        if (!ProcessVmManager::QueryMappedFilename(ProcessHandle, QueryVa, ImgPath) &&
            !SectionHandleManager::LookupMappedViewImagePath(QueryVa, ImgPath)) {
            return (NTSTATUS)0xC0000141L; // STATUS_INVALID_ADDRESS
        }
        const uint64_t RawBytes = (uint64_t)ImgPath.size() * sizeof(wchar_t);
        if (RawBytes > 0xFFFCu)
            return (NTSTATUS)0xC0000004L; // STATUS_INFO_LENGTH_MISMATCH
        const USHORT ByteLen = (USHORT)RawBytes;
        const uint64_t Needed = sizeof(UNICODE_STRING) + (uint64_t)ByteLen + sizeof(wchar_t);
        if (HostRetLen) *HostRetLen = Needed;
        if (MemInfoLength < Needed)
            return (NTSTATUS)0x80000005L; // STATUS_BUFFER_OVERFLOW
        if (!HostInfo)
            return (NTSTATUS)0xC0000005L;
        auto* Out = (uint8_t*)HostInfo;
        memset(Out, 0, (size_t)Needed);
        auto* Us = (UNICODE_STRING*)Out;
        Us->Length = ByteLen;
        Us->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
        Us->Buffer = (PWSTR)((uint64_t)MemInfo + sizeof(UNICODE_STRING));
        memcpy(Out + sizeof(UNICODE_STRING), ImgPath.c_str(), ByteLen + sizeof(wchar_t));
        return STATUS_SUCCESS;
    }
    if (MemInfoClass != 0) {
        return (NTSTATUS)0xC0000003L; // STATUS_INVALID_INFO_CLASS
    }
    if (MemInfoLength < sizeof(MEMORY_BASIC_INFORMATION)) {
        if (HostRetLen) *HostRetLen = sizeof(MEMORY_BASIC_INFORMATION);
        return (NTSTATUS)0xC0000004L; // STATUS_INFO_LENGTH_MISMATCH
    }
    if (!HostInfo) {
        return (NTSTATUS)0xC0000005L; // STATUS_ACCESS_VIOLATION
    }

    auto* Mbi = (PMEMORY_BASIC_INFORMATION)HostInfo;
    uint64_t QueryVa = (uint64_t)BaseAddress;
    if (ProcessVmManager::QueryVirtualMemory(ProcessHandle, QueryVa, Mbi)) {
        if (HostRetLen) *HostRetLen = sizeof(MEMORY_BASIC_INFORMATION);
        return 0;
    }
    uint64_t OutBase = 0; void* OutHost = nullptr; uint64_t OutSize = 0;
    if (UnicornMem::FindAllocation(QueryVa, OutBase, OutHost, OutSize)) {
        uint64_t PageBase = QueryVa & ~0xFFFULL;
        ULONG PageProt = UcPermsToNtProtect(UnicornMem::GetPageProtection(PageBase, UC_PROT_READ | UC_PROT_WRITE));
        memset(Mbi, 0, sizeof(MEMORY_BASIC_INFORMATION));
        Mbi->BaseAddress = (PVOID)PageBase;
        Mbi->AllocationBase = (PVOID)OutBase;
        Mbi->AllocationProtect = PageProt;
        Mbi->RegionSize = OutSize - (PageBase - OutBase);
        Mbi->State = MEM_COMMIT;
        Mbi->Protect = PageProt;
        Mbi->Type = MEM_PRIVATE;
        if (HostRetLen) *HostRetLen = sizeof(MEMORY_BASIC_INFORMATION);
        return 0;
    }
    {
        std::shared_lock<std::shared_mutex> RLock(UnicornEmu::RegionsLock);
        for (const auto& Reg : UnicornEmu::MappedRegions) {
            if (QueryVa >= Reg.UcBase && QueryVa < Reg.UcBase + Reg.Size) {
                uint64_t PageBase = QueryVa & ~0xFFFULL;
                ULONG PageProt = UcPermsToNtProtect(UnicornMem::GetPageProtection(PageBase, Reg.Perms ? Reg.Perms : UC_PROT_READ));
                memset(Mbi, 0, sizeof(MEMORY_BASIC_INFORMATION));
                Mbi->BaseAddress = (PVOID)PageBase;
                Mbi->AllocationBase = (PVOID)Reg.UcBase;
                Mbi->AllocationProtect = UcPermsToNtProtect(Reg.Perms ? Reg.Perms : UC_PROT_READ);
                Mbi->RegionSize = (Reg.UcBase + Reg.Size) - PageBase;
                Mbi->State = MEM_COMMIT;
                Mbi->Protect = PageProt;
                Mbi->Type = (Reg.UcBase >= 0xFFFF800000000000ULL) ? MEM_IMAGE : MEM_PRIVATE;
                if (HostRetLen) *HostRetLen = sizeof(MEMORY_BASIC_INFORMATION);
                return 0;
            }
        }
    }
    if (QueryVa <= 0x00007FFFFFFEFFFFULL) {
        uint64_t PageBase = QueryVa & ~0xFFFULL;
        memset(Mbi, 0, sizeof(MEMORY_BASIC_INFORMATION));
        Mbi->BaseAddress = (PVOID)PageBase;
        Mbi->AllocationBase = nullptr;
        Mbi->AllocationProtect = 0;
        Mbi->RegionSize = 0x1000ULL;
        Mbi->State = MEM_FREE;
        Mbi->Protect = PAGE_NOACCESS;
        Mbi->Type = 0;
        if (HostRetLen) *HostRetLen = sizeof(MEMORY_BASIC_INFORMATION);
        return 0;
    }
    return (NTSTATUS)0xC000000DL; // STATUS_INVALID_PARAMETER
}

NTSTATUS h_NtManageHotPatch(ULONG PatchInfoClass, PVOID PatchInfo, ULONG PatchInfoLength, PULONG ReturnLength) {
    (void)PatchInfo; (void)PatchInfoLength;
    auto HostRetLen = UcPtr(ReturnLength);
    if (HostRetLen) *HostRetLen = 0;
    Logger::Log("{YEL}\tNtManageHotPatch: class=0x%x -> STATUS_NOT_SUPPORTED{RESET}\n", PatchInfoClass);
    return (NTSTATUS)0xC00000BB;
}

NTSTATUS h_NtQuerySystemEnvironmentValueEx(
    PUNICODE_STRING VariableName, PVOID VendorGuid, PVOID Value, PULONG ValueLength, PULONG Attributes)
{
    (void)VendorGuid;
    auto HostName = UcPtr(VariableName);
    std::wstring VarStr = L"(null)";
    if (HostName && HostName->Buffer && HostName->Length > 0) {
        if (auto HostBuf = UcPtr(HostName->Buffer)) {
            size_t Chars = HostName->Length / sizeof(wchar_t);
            VarStr.assign(HostBuf, Chars > 260 ? 260 : Chars);
        }
    }
    auto HostLen = UcPtr(ValueLength);
    auto HostVal = UcPtr(Value);
    auto HostAttr = UcPtr(Attributes);
    Logger::Log("{YEL}\t[UEFI] NtQuerySystemEnvironmentValueEx: %ls{RESET}\n", VarStr.c_str());
    if (_wcsicmp(VarStr.c_str(), L"SecureBoot") == 0) {
        ULONG InLen = HostLen ? *HostLen : 0;
        if (HostLen) *HostLen = 1;
        if (HostAttr) *HostAttr = 0x7;
        if (InLen < 1 || !HostVal) return (NTSTATUS)0xC0000023;
        *(uint8_t*)HostVal = 1;
        return 0;
    }
    if (_wcsicmp(VarStr.c_str(), L"BootOrder") == 0) {
        ULONG InLen = HostLen ? *HostLen : 0;
        if (HostLen) *HostLen = 2;
        if (HostAttr) *HostAttr = 0x7;
        if (InLen < 2 || !HostVal) return (NTSTATUS)0xC0000023;
        *(uint16_t*)HostVal = 0;
        return 0;
    }
    if (HostLen) *HostLen = 0;
    return (NTSTATUS)0xC0000100;
}

NTSTATUS h_NtQueryLicenseValue(
    PUNICODE_STRING ValueName, PULONG Type, PVOID Data, ULONG DataSize, PULONG ResultDataSize)
{
    auto HostName = UcPtr(ValueName);
    std::wstring ValStr = L"(null)";
    if (HostName && HostName->Buffer && HostName->Length > 0) {
        if (auto HostBuf = UcPtr(HostName->Buffer)) {
            size_t Chars = HostName->Length / sizeof(wchar_t);
            ValStr.assign(HostBuf, Chars > 260 ? 260 : Chars);
        }
    }
    auto HostType = UcPtr(Type);
    auto HostData = UcPtr(Data);
    auto HostResSize = UcPtr(ResultDataSize);
    Logger::Log("{YEL}\t[LICENSE] NtQueryLicenseValue: %ls (DataSize=%u){RESET}\n", ValStr.c_str(), DataSize);
    if (_wcsicmp(ValStr.c_str(), L"Kernel-VMDetection-Private") == 0 ||
        _wcsnicmp(ValStr.c_str(), L"Security-SPP-", 13) == 0 ||
        _wcsnicmp(ValStr.c_str(), L"CodeIntegrity-", 14) == 0) {
        if (HostResSize) *HostResSize = 4;
        if (HostType) *HostType = 4;
        if (DataSize < 4 || !HostData) return (NTSTATUS)0xC0000023;
        *(uint32_t*)HostData = 0;
        return 0;
    }
    if (HostResSize) *HostResSize = 0;
    return (NTSTATUS)0xC0000034;
}
