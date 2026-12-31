#include "include/unaligned_io.h"
#include "nt_query.h"
#include "api/nt/nt_memory.h"
#include "api/ps/ps_process.h"
#include "core/diagnostics/diag_center.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/loader/os_layout.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <cstring>
#include <intrin.h>
#include <string>
#include <vector>

namespace {

bool IsEffectiveGuestAmdCpu() {
    const auto Prof = KevlarTelemetry::GetProfileSnapshot();
    if (Prof.Loaded && !Prof.CpuVendor.empty()) {
        return Prof.CpuVendor == "AuthenticAMD";
    }
    if (UnicornEmu::IntelCpuSpoofEnabled) {
        return false;
    }
    int CpuInfo[4] = {};
    __cpuid(CpuInfo, 0);
    return (uint32_t)CpuInfo[1] == 0x68747541u &&
           (uint32_t)CpuInfo[3] == 0x69746E65u &&
           (uint32_t)CpuInfo[2] == 0x444D4163u;
}

void AppendSmbiosStruct(
    std::vector<uint8_t>& Out,
    uint8_t Type,
    uint16_t Handle,
    const std::vector<uint8_t>& FormattedPayload,
    const std::vector<std::string>& Strings)
{
    uint8_t HdrLen = (uint8_t)(4u + FormattedPayload.size());
    Out.push_back(Type);
    Out.push_back(HdrLen);
    Out.push_back((uint8_t)(Handle & 0xFFu));
    Out.push_back((uint8_t)((Handle >> 8) & 0xFFu));
    Out.insert(Out.end(), FormattedPayload.begin(), FormattedPayload.end());
    if (Strings.empty()) {
        Out.push_back(0);
        Out.push_back(0);
    } else {
        for (const auto& S : Strings) {
            for (char Ch : S) {
                if (Ch != '\0') Out.push_back((uint8_t)Ch);
            }
            Out.push_back(0);
        }
        Out.push_back(0);
    }
}

std::vector<uint8_t> BuildSyntheticRawSmbiosData(bool IsGuestVmProfile) {
    const auto Prof = KevlarTelemetry::GetProfileSnapshot();
    std::string BiosVendor = !Prof.BiosVendor.empty()
        ? Prof.BiosVendor
        : (IsGuestVmProfile ? "Phoenix Technologies LTD" : "Generic UEFI BIOS");
    std::string BiosVer    = !Prof.BiosVersion.empty()
        ? Prof.BiosVersion
        : (IsGuestVmProfile ? "6.00" : "1.00");
    std::string BiosDate   = !Prof.BiosDate.empty() ? Prof.BiosDate : "01/01/2025";
    std::string SysManuf   = (!Prof.SmbiosManufacturer.empty())
        ? Prof.SmbiosManufacturer
        : (IsGuestVmProfile ? "Microsoft Corporation" : "Generic Manufacturer");
    std::string SysProd    = (!Prof.SmbiosProduct.empty())
        ? Prof.SmbiosProduct
        : (IsGuestVmProfile ? "Virtual Machine" : "Generic System");
    std::string SysVer     = !Prof.SmbiosVersion.empty() ? Prof.SmbiosVersion : "1.0";
    std::string SysSerial  = !Prof.SmbiosSerial.empty() ? Prof.SmbiosSerial : "000000000000";
    std::string BoardProd  = !Prof.BaseBoardProduct.empty() ? Prof.BaseBoardProduct : "Generic Baseboard";
    std::string BoardSer   = !Prof.BaseBoardSerial.empty() ? Prof.BaseBoardSerial : "000000000000";
    const bool IsAmd       = IsEffectiveGuestAmdCpu();
    std::string CpuManuf   = IsAmd ? "Advanced Micro Devices, Inc." : "Intel(R) Corporation";
    std::string CpuVer     = (!Prof.CpuBrand.empty())
        ? Prof.CpuBrand
        : (IsAmd ? "AMD Ryzen 7 7700X 8-Core Processor" : "13th Gen Intel(R) Core(TM) i7-13700K");

    std::vector<uint8_t> Tables;
    // Type 0: BIOS Information (24 bytes total = 20 payload)
    {
        std::vector<uint8_t> P(20, 0);
        P[0] = 1; // Vendor string #1
        P[1] = 2; // BIOS Version string #2
        P[4] = 3; // BIOS Release Date string #3
        P[5] = 0xFF; // 16 MB ROM
        P[6] = 0x90; P[7] = 0x98; // PCI + Upgradeable + Shadowing + ACPI + UEFI
        P[14] = 0x08; // UEFI supported
        P[16] = 1; P[17] = 10;
        AppendSmbiosStruct(Tables, 0, 0x0000, P, { BiosVendor, BiosVer, BiosDate });
    }
    // Type 1: System Information (27 bytes total = 23 payload)
    {
        std::vector<uint8_t> P(23, 0);
        P[0] = 1; // Manufacturer
        P[1] = 2; // Product Name
        P[2] = 3; // Version
        P[3] = 4; // Serial Number
        const uint8_t Uuid[16] = {
            0x4C, 0x82, 0x19, 0xA3, 0x7E, 0x51, 0x4B, 0x92,
            0x9A, 0x3D, 0x74, 0x56, 0x3C, 0x82, 0x1B, 0x44
        };
        memcpy(P.data() + 4, Uuid, 16);
        P[20] = 0x06; // Power Switch wakeup
        P[21] = 5;    // SKU
        P[22] = 6;    // Family
        AppendSmbiosStruct(Tables, 1, 0x0001, P, { SysManuf, SysProd, SysVer, SysSerial, "Default string", "Desktop" });
    }
    // Type 2: Baseboard Information (15 bytes total = 11 payload)
    {
        std::vector<uint8_t> P(11, 0);
        P[0] = 1; // Manufacturer
        P[1] = 2; // Product
        P[2] = 3; // Version
        P[3] = 4; // Serial
        P[5] = 0x09; // Hosting board + replaceable
        P[9] = 0x0A; // Motherboard
        AppendSmbiosStruct(Tables, 2, 0x0002, P, { SysManuf, BoardProd, "2.0", BoardSer });
    }
    // Type 4: Processor Information (42 bytes total = 38 payload)
    {
        uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
        std::vector<uint8_t> P(38, 0);
        P[0] = 1;    // Socket Designation
        P[1] = 0x03; // Central Processor
        P[2] = 0x02; // Family
        P[3] = 2;    // Manufacturer
        P[12] = 3;   // Processor Version
        P[14] = 100; // External Clock 100 MHz
        WriteLe<uint16_t>(P.data() + 16, static_cast<uint16_t>(5000)); // Max Speed
        WriteLe<uint16_t>(P.data() + 18, static_cast<uint16_t>(3000)); // Current Speed
        P[20] = 0x41; // CPU Populated, Enabled
        P[31] = (uint8_t)CpuCnt; // Core Count
        P[32] = (uint8_t)CpuCnt; // Core Enabled
        P[33] = (uint8_t)CpuCnt; // Thread Count
        P[34] = 0xEC; // 64-bit, Multi-Core, Execute Protection
        AppendSmbiosStruct(Tables, 4, 0x0004, P, { IsAmd ? "AM5" : "LGA1700", CpuManuf, CpuVer });
    }
    // Type 127: End-of-Table
    AppendSmbiosStruct(Tables, 127, 0x007F, {}, {});

    std::vector<uint8_t> Raw(8 + Tables.size(), 0);
    Raw[0] = 0; // Used20CallingMethod
    Raw[1] = 3; // SMBIOSMajorVersion
    Raw[2] = 5; // SMBIOSMinorVersion
    Raw[3] = 0; // DmiRevision
    WriteLe<uint32_t>(Raw.data() + 4, static_cast<uint32_t>((uint32_t)Tables.size()));
    memcpy(Raw.data() + 8, Tables.data(), Tables.size());
    return Raw;
}

std::vector<uint32_t> GetActiveAcpiTableIds() {
    const bool IsAmd = IsEffectiveGuestAmdCpu();
    std::vector<uint32_t> Ids = {
        0x4746434Du, // 'MCFG'
        0x50434146u, // 'FACP'
        0x43495041u, // 'APIC'
        0x54455048u, // 'HPET'
    };
    Ids.push_back(IsAmd ? 0x53525649u /*'IVRS'*/ : 0x52414D44u /*'DMAR'*/);
    if (!KevlarGlobal::DisableTpm) {
        Ids.push_back(0x324D5054u /*'TPM2'*/);
    }
    return Ids;
}

bool BuildSyntheticAcpiTable(uint32_t Sig, bool IsGuestVmProfile, std::vector<uint8_t>& OutTbl) {
    OutTbl.clear();
    const auto ValidIds = GetActiveAcpiTableIds();
    bool Allowed = false;
    for (uint32_t V : ValidIds) {
        if (V == Sig) { Allowed = true; break; }
    }
    if (!Allowed) {
        return false;
    }

    if (Sig == 0x4746434Du) { // 'MCFG'
        OutTbl.assign(60u, 0u);
        WriteLe<uint64_t>(OutTbl.data() + 44, static_cast<uint64_t>(0xE0000000ULL));
        OutTbl[55] = 0xFFu;
    } else if (Sig == 0x50434146u) { // 'FACP' (FADT)
        OutTbl.assign(276u, 0u);
        OutTbl[45] = 1u; // Preferred_PM_Profile = Desktop
        WriteLe<uint16_t>(OutTbl.data() + 46, static_cast<uint16_t>(9u)); // SCI_INT
        WriteLe<uint32_t>(OutTbl.data() + 48, static_cast<uint32_t>(0xB2u)); // SMI_CMD
        WriteLe<uint32_t>(OutTbl.data() + 76, static_cast<uint32_t>(0x408u)); // PM_TMR_BLK
        OutTbl[91] = 4u; // PM_TMR_LEN
        WriteLe<uint32_t>(OutTbl.data() + 112, static_cast<uint32_t>(0x000085A5u)); // Flags (WBINVD, TMR_VAL_EXT, SLP_BUTTON, etc.)
    } else if (Sig == 0x43495041u) { // 'APIC' (MADT)
        uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
        OutTbl.assign(44u + CpuCnt * 8u + 12u, 0u);
        WriteLe<uint32_t>(OutTbl.data() + 36, static_cast<uint32_t>(0xFEE00000u));
        WriteLe<uint32_t>(OutTbl.data() + 40, static_cast<uint32_t>(1u));
        size_t Off = 44u;
        for (uint32_t C = 0; C < CpuCnt; ++C) {
            OutTbl[Off + 0] = 0u; // Processor Local APIC
            OutTbl[Off + 1] = 8u;
            OutTbl[Off + 2] = (uint8_t)C;
            OutTbl[Off + 3] = (uint8_t)C;
            WriteLe<uint32_t>(OutTbl.data() + Off + 4, static_cast<uint32_t>(1u)); // Enabled
            Off += 8u;
        }
        OutTbl[Off + 0] = 1u; // I/O APIC
        OutTbl[Off + 1] = 12u;
        WriteLe<uint32_t>(OutTbl.data() + Off + 4, static_cast<uint32_t>(0xFEC00000u));
    } else if (Sig == 0x54455048u) { // 'HPET'
        OutTbl.assign(56u, 0u);
        WriteLe<uint32_t>(OutTbl.data() + 36, static_cast<uint32_t>(0x8086A201u));
        OutTbl[41] = 64u;
        WriteLe<uint64_t>(OutTbl.data() + 44, static_cast<uint64_t>(0xFED00000ULL));
        WriteLe<uint16_t>(OutTbl.data() + 53, static_cast<uint16_t>(0x0080u));
    } else if (Sig == 0x52414D44u) { // 'DMAR'
        OutTbl.assign(72u, 0u);
        OutTbl[36] = 38u;
        OutTbl[37] = 1u;
        WriteLe<uint16_t>(OutTbl.data() + 50, static_cast<uint16_t>(24u));
        OutTbl[52] = 1u;
        WriteLe<uint64_t>(OutTbl.data() + 56, static_cast<uint64_t>(0xFED90000ULL));
    } else if (Sig == 0x53525649u) { // 'IVRS'
        OutTbl.assign(48u, 0u);
        WriteLe<uint32_t>(OutTbl.data() + 36, static_cast<uint32_t>(0x00203043u));
    } else if (Sig == 0x324D5054u) { // 'TPM2'
        OutTbl.assign(52u, 0u);
        WriteLe<uint64_t>(OutTbl.data() + 40, static_cast<uint64_t>(0xFED40040ULL));
        WriteLe<uint32_t>(OutTbl.data() + 48, static_cast<uint32_t>(7u));
    } else {
        return false;
    }

    WriteLe<uint32_t>(OutTbl.data() + 0, static_cast<uint32_t>(Sig));
    WriteLe<uint32_t>(OutTbl.data() + 4, static_cast<uint32_t>((uint32_t)OutTbl.size()));
    OutTbl[8] = (Sig == 0x50434146u) ? 6u : 1u;
    if (IsGuestVmProfile) {
        memcpy(OutTbl.data() + 10, "SBB_HV", 6);
        memcpy(OutTbl.data() + 16, "SBB_HV_ ", 8);
    } else {
        memcpy(OutTbl.data() + 10, "ALASKA", 6);
        memcpy(OutTbl.data() + 16, "A M I   ", 8);
    }
    WriteLe<uint32_t>(OutTbl.data() + 24, static_cast<uint32_t>(0x01072009u));
    WriteLe<uint32_t>(OutTbl.data() + 28, static_cast<uint32_t>(0x20494D41u));
    WriteLe<uint32_t>(OutTbl.data() + 32, static_cast<uint32_t>(0x00010013u));
    OutTbl[9] = 0u;
    uint8_t Sum = 0u;
    for (uint8_t B : OutTbl) Sum = (uint8_t)(Sum + B);
    OutTbl[9] = (uint8_t)(0u - Sum);
    return true;
}

} // namespace

namespace NtQueryDetail {

NTSTATUS HandleSyntheticSystemProcessInfo(
    uintptr_t SystemInformation, ULONG SystemInformationLength,
    uintptr_t HostSysInfo, bool HostBufValid,
    uc_engine* Engine, ULONG& OutReturnLen)
{
    std::vector<SyntheticProcessSnapshotEntry> Procs;
    CollectSyntheticProcessSnapshots(Procs);

    struct LayoutRow {
        size_t Offset = 0;
        size_t EntrySize = 0;
        size_t NameRelOff = 0;
        size_t NameBytes = 0;
    };
    std::vector<LayoutRow> Rows(Procs.size());
    size_t TotalBytes = 0;
    for (size_t I = 0; I < Procs.size(); ++I) {
        const auto& P = Procs[I];
        size_t ThrBytes = P.ThreadIds.size() * 0x50u;
        size_t NameBytes = P.ImageName.empty() ? 0u : (P.ImageName.size() * sizeof(wchar_t));
        size_t StrAlloc = P.ImageName.empty() ? 0u : (NameBytes + sizeof(wchar_t));
        size_t NameRel = 0x100u + ThrBytes;
        size_t EntrySz = (NameRel + StrAlloc + 7u) & ~size_t(7u);
        Rows[I] = { TotalBytes, EntrySz, NameRel, NameBytes };
        TotalBytes += EntrySz;
    }

    OutReturnLen = (ULONG)TotalBytes;
    if (SystemInformationLength < (ULONG)TotalBytes || SystemInformation == 0 || (!HostBufValid && !Engine)) {
        return (NTSTATUS)0xC0000004L; // STATUS_INFO_LENGTH_MISMATCH
    }

    std::vector<uint8_t> Buf(TotalBytes, 0);
    int64_t Elapsed100Ns = ComputeVirtualElapsed100Ns();
    if (Elapsed100Ns < 100000LL) Elapsed100Ns = 100000LL;

    for (size_t I = 0; I < Procs.size(); ++I) {
        const auto& P = Procs[I];
        const auto& R = Rows[I];
        uint8_t* Ent = Buf.data() + R.Offset;

        WriteLe<uint32_t>(Ent + 0x00, static_cast<uint32_t>((I + 1 < Procs.size()) ? (uint32_t)R.EntrySize : 0u)); // NextEntryOffset
        WriteLe<uint32_t>(Ent + 0x04, static_cast<uint32_t>((uint32_t)P.ThreadIds.size()));                        // NumberOfThreads
        WriteLe<int64_t>(Ent + 0x20, static_cast<int64_t>(P.CreateTime100Ns));                                   // CreateTime
        WriteLe<int64_t>(Ent + 0x28, static_cast<int64_t>((P.Pid > 4) ? (Elapsed100Ns / 8) : 0));                // UserTime
        WriteLe<int64_t>(Ent + 0x30, static_cast<int64_t>(Elapsed100Ns / 4));                                    // KernelTime
        WriteLe<uint16_t>(Ent + 0x38, static_cast<uint16_t>((uint16_t)R.NameBytes));                               // ImageName.Length
        WriteLe<uint16_t>(Ent + 0x3A, static_cast<uint16_t>(P.ImageName.empty() ? 0u : (uint16_t)(R.NameBytes + sizeof(wchar_t))));
        WriteLe<uint64_t>(Ent + 0x40, static_cast<uint64_t>(P.ImageName.empty() ? 0ULL : ((uint64_t)SystemInformation + R.Offset + R.NameRelOff)));
        WriteLe<int32_t>(Ent + 0x48, static_cast<int32_t>((P.Pid == 0) ? 0 : 8));                                // BasePriority
        WriteLe<uint64_t>(Ent + 0x50, static_cast<uint64_t>(P.Pid));                                               // UniqueProcessId
        WriteLe<uint64_t>(Ent + 0x58, static_cast<uint64_t>(P.ParentPid));                                         // InheritedFromUniqueProcessId
        WriteLe<uint32_t>(Ent + 0x60, static_cast<uint32_t>((P.Pid == 0) ? 0u : 128u));                            // HandleCount
        WriteLe<uint32_t>(Ent + 0x64, static_cast<uint32_t>(P.SessionId));                                         // SessionId
        WriteLe<uint64_t>(Ent + 0xB0, static_cast<uint64_t>(0x10000000ULL));                                       // PeakVirtualSize
        WriteLe<uint64_t>(Ent + 0xB8, static_cast<uint64_t>(0x08000000ULL));                                       // VirtualSize
        WriteLe<uint64_t>(Ent + 0xC8, static_cast<uint64_t>(0x02000000ULL));                                       // PeakWorkingSetSize
        WriteLe<uint64_t>(Ent + 0xD0, static_cast<uint64_t>(0x01800000ULL));                                       // WorkingSetSize

        for (size_t T = 0; T < P.ThreadIds.size(); ++T) {
            uint8_t* Thr = Ent + 0x100u + T * 0x50u;
            WriteLe<int64_t>(Thr + 0x00, static_cast<int64_t>(Elapsed100Ns / 8));       // KernelTime
            WriteLe<int64_t>(Thr + 0x08, static_cast<int64_t>(0));                      // UserTime
            WriteLe<int64_t>(Thr + 0x10, static_cast<int64_t>(P.CreateTime100Ns));      // CreateTime
            WriteLe<uint32_t>(Thr + 0x18, static_cast<uint32_t>(120u));                   // WaitTime
            WriteLe<uint64_t>(Thr + 0x20, static_cast<uint64_t>((P.Pid <= 4) ? SYSMOD_BASE_UC : 0x00007FF600001000ULL));
            WriteLe<uint64_t>(Thr + 0x28, static_cast<uint64_t>(P.Pid));                  // ClientId.UniqueProcess
            WriteLe<uint64_t>(Thr + 0x30, static_cast<uint64_t>(P.ThreadIds[T]));         // ClientId.UniqueThread
            WriteLe<int32_t>(Thr + 0x38, static_cast<int32_t>((P.Pid == 0) ? 0 : 9));   // Priority
            WriteLe<int32_t>(Thr + 0x3C, static_cast<int32_t>((P.Pid == 0) ? 0 : 8));   // BasePriority
            WriteLe<uint32_t>(Thr + 0x40, static_cast<uint32_t>(256u));                   // ContextSwitches
            WriteLe<uint32_t>(Thr + 0x44, static_cast<uint32_t>((T == 0) ? 2u : 5u));     // ThreadState (Running / Waiting)
            WriteLe<uint32_t>(Thr + 0x48, static_cast<uint32_t>(5u));                     // WaitReason (Executive)
        }

        if (!P.ImageName.empty()) {
            memcpy(Ent + R.NameRelOff, P.ImageName.c_str(), R.NameBytes + sizeof(wchar_t));
        }
    }

    if (HostBufValid) {
        memcpy((void*)HostSysInfo, Buf.data(), Buf.size());
    } else if (Engine) {
        uc_mem_write(Engine, SystemInformation, Buf.data(), Buf.size());
    }
    return 0;
}

NTSTATUS HandleSyntheticFirmwareTableInfo(
    uintptr_t SystemInformation, ULONG SystemInformationLength,
    uintptr_t HostSysInfo, bool HostBufValid,
    uint64_t CallerRva, bool IsGuestVmProfile,
    uc_engine* Engine, ULONG& OutReturnLen)
{
    if (SystemInformationLength < 16 || SystemInformation == 0 || (!HostBufValid && !Engine)) {
        OutReturnLen = 16;
        return (NTSTATUS)0xC0000004L; // STATUS_INFO_LENGTH_MISMATCH
    }

    uint8_t Hdr[16] = {};
    if (HostBufValid) {
        memcpy(Hdr, (const void*)HostSysInfo, 16);
    } else {
        uc_mem_read(Engine, SystemInformation, Hdr, 16);
    }

    uint32_t ProviderSig = ReadLe<uint32_t>(Hdr + 0);
    uint32_t Action      = ReadLe<uint32_t>(Hdr + 4);
    uint32_t TableId     = ReadLe<uint32_t>(Hdr + 8);

    const bool IsRsmb = (ProviderSig == 0x52534D42u || ProviderSig == 0x424D5352u); // 'RSMB'
    const bool IsAcpi = (ProviderSig == 0x41435049u || ProviderSig == 0x49504341u); // 'ACPI'
    const bool IsFirm = (ProviderSig == 0x4649524Du || ProviderSig == 0x4D524946u); // 'FIRM'

    if (IsFirm || (!IsRsmb && !IsAcpi)) {
        OutReturnLen = 0;
        return (NTSTATUS)0xC0000002L; // STATUS_NOT_IMPLEMENTED
    }

    std::vector<uint8_t> Payload;
    if (IsRsmb) {
        if (Action == 0) { // Enumerate
            Payload.resize(4, 0); // single SMBIOS table ID 0
        } else if (Action == 1) { // Get
            if (TableId != 0) {
                OutReturnLen = 0;
                return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
            }
            Payload = BuildSyntheticRawSmbiosData(IsGuestVmProfile);
        } else {
            OutReturnLen = 0;
            return (NTSTATUS)0xC000000DL; // STATUS_INVALID_PARAMETER
        }
    } else if (IsAcpi) {
        if (Action == 0) { // Enumerate
            auto Ids = GetActiveAcpiTableIds();
            Payload.resize(Ids.size() * sizeof(uint32_t));
            memcpy(Payload.data(), Ids.data(), Payload.size());
        } else if (Action == 1) { // Get
            if (!BuildSyntheticAcpiTable(TableId, IsGuestVmProfile, Payload)) {
                OutReturnLen = 0;
                return (NTSTATUS)0xC0000034L; // STATUS_OBJECT_NAME_NOT_FOUND
            }
        } else {
            OutReturnLen = 0;
            return (NTSTATUS)0xC000000DL;
        }
    }

    ULONG TableSize = (ULONG)Payload.size();
    ULONG RequiredSize = 16u + TableSize;
    OutReturnLen = RequiredSize;
    WriteLe<uint32_t>(Hdr + 12, static_cast<uint32_t>(TableSize));

    if (SystemInformationLength < RequiredSize) {
        if (HostBufValid) memcpy((void*)HostSysInfo, Hdr, 16);
        else if (Engine) uc_mem_write(Engine, SystemInformation, Hdr, 16);
        return (NTSTATUS)0xC0000023L; // STATUS_BUFFER_TOO_SMALL
    }

    if (HostBufValid) {
        memcpy((void*)HostSysInfo, Hdr, 16);
        if (TableSize > 0) memcpy((uint8_t*)HostSysInfo + 16, Payload.data(), TableSize);
    } else if (Engine) {
        uc_mem_write(Engine, SystemInformation, Hdr, 16);
        if (TableSize > 0) uc_mem_write(Engine, SystemInformation + 16, Payload.data(), TableSize);
    }

    Logger::Log("  {MAG}NtQuerySystemInformation(0x4C) %s action=%u table=0x%08x -> %u B caller=drv+0x%llx{RESET}\n",
        IsRsmb ? "RSMB" : "ACPI", Action, TableId, TableSize, CallerRva);

    if (DIAG_IS_ENABLED()) {
        FirmwareQueryEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.AccessType = ACCESS_API;
        Ev.BufferAddr = SystemInformation;
        Ev.InputLen = SystemInformationLength;
        Ev.OutputLen = RequiredSize;
        Ev.Status = 0;
        Ev.Provider = ProviderSig;
        Ev.Action = Action;
        Ev.TableId = TableId;
        Ev.IsFake = 1;
        strncpy(Ev.ProviderName, IsRsmb ? "RSMB" : "ACPI", sizeof(Ev.ProviderName) - 1);
        if (!Payload.empty()) {
            memcpy(Ev.First32Bytes, Payload.data(), Payload.size() < 32 ? Payload.size() : 32);
        }
        DIAG_FW_QUERY(Ev);
    }
    return 0;
}

NTSTATUS FormatRegistryValueInfo(
    uint32_t InfoClass,
    const std::wstring& ValName,
    ULONG Type,
    const uint8_t* Data,
    ULONG DataSize,
    void* HostOut,
    bool HasGuestOutPtr,
    ULONG Length,
    PULONG HostResLen)
{
    const ULONG NameBytes = (ULONG)(ValName.size() * sizeof(wchar_t));
    auto* Out = (uint8_t*)HostOut;
    auto CheckTarget = [&](ULONG FixedHdr, ULONG Required) -> NTSTATUS {
        if (HostResLen) *HostResLen = Required;
        if (Length > 0 && (!Out || !HasGuestOutPtr)) return (NTSTATUS)0xC0000005L;
        if (Length < FixedHdr) return (NTSTATUS)0xC0000023L;
        if (!Out) return (NTSTATUS)0xC0000005L;
        return 0;
    };

    if (InfoClass == 0u) { // KeyValueBasicInformation
        const ULONG Required = 12u + NameBytes;
        if (NTSTATUS Pre = CheckTarget(12u, Required); Pre != 0) return Pre;
        ULONG CopyName = (Length - 12u < NameBytes) ? (Length - 12u) : NameBytes;
        WriteLe<ULONG>(Out + 0, static_cast<ULONG>(0));
        WriteLe<ULONG>(Out + 4, static_cast<ULONG>(Type));
        WriteLe<ULONG>(Out + 8, static_cast<ULONG>(NameBytes));
        if (CopyName > 0) memcpy(Out + 12, ValName.c_str(), CopyName);
        return (Length < Required) ? (NTSTATUS)0x80000005L : 0;
    }
    if (InfoClass == 1u) { // KeyValueFullInformation
        const ULONG DataOffset = ((20u + NameBytes) + 7u) & ~7u;
        const ULONG Required = DataOffset + DataSize;
        if (NTSTATUS Pre = CheckTarget(20u, Required); Pre != 0) return Pre;
        ULONG WipeBytes = (Length < Required) ? Length : Required;
        memset(Out, 0, WipeBytes);
        WriteLe<ULONG>(Out + 0, static_cast<ULONG>(0));
        WriteLe<ULONG>(Out + 4, static_cast<ULONG>(Type));
        WriteLe<ULONG>(Out + 8, static_cast<ULONG>(DataOffset));
        WriteLe<ULONG>(Out + 12, static_cast<ULONG>(DataSize));
        WriteLe<ULONG>(Out + 16, static_cast<ULONG>(NameBytes));
        if (NameBytes > 0 && Length > 20u) {
            ULONG CopyName = (Length - 20u < NameBytes) ? (Length - 20u) : NameBytes;
            memcpy(Out + 20, ValName.c_str(), CopyName);
        }
        if (Data && DataSize > 0 && Length > DataOffset) {
            ULONG CopyData = (Length - DataOffset < DataSize) ? (Length - DataOffset) : DataSize;
            memcpy(Out + DataOffset, Data, CopyData);
        }
        return (Length < Required) ? (NTSTATUS)0x80000005L : 0;
    }
    if (InfoClass == 2u) { // KeyValuePartialInformation
        const ULONG Required = 12u + DataSize;
        if (NTSTATUS Pre = CheckTarget(12u, Required); Pre != 0) return Pre;
        ULONG CopyData = (Length - 12u < DataSize) ? (Length - 12u) : DataSize;
        WriteLe<ULONG>(Out + 0, static_cast<ULONG>(0));
        WriteLe<ULONG>(Out + 4, static_cast<ULONG>(Type));
        WriteLe<ULONG>(Out + 8, static_cast<ULONG>(DataSize));
        if (Data && CopyData > 0) memcpy(Out + 12, Data, CopyData);
        return (Length < Required) ? (NTSTATUS)0x80000005L : 0;
    }
    if (InfoClass == 4u) { // KeyValuePartialInformationAlign64
        const ULONG Required = 8u + DataSize;
        if (NTSTATUS Pre = CheckTarget(8u, Required); Pre != 0) return Pre;
        ULONG CopyData = (Length - 8u < DataSize) ? (Length - 8u) : DataSize;
        WriteLe<ULONG>(Out + 0, static_cast<ULONG>(Type));
        WriteLe<ULONG>(Out + 4, static_cast<ULONG>(DataSize));
        if (Data && CopyData > 0) memcpy(Out + 8, Data, CopyData);
        return (Length < Required) ? (NTSTATUS)0x80000005L : 0;
    }
    return (NTSTATUS)0xC000000DL;
}

} // namespace NtQueryDetail

NTSTATUS h_NtQueryInformationProcess(
    HANDLE ProcessHandle, PROCESSINFOCLASS ProcessInformationClass, PVOID ProcessInformation,
    ULONG ProcessInformationLength, PULONG ReturnLength)
{
    auto* Engine = UnicornThread::GetCurrentEngine();
    if (!Engine) Engine = UnicornEmu::PrimaryEngine;

    auto* HostProcInfo = ProcessInformation ? (uint8_t*)UcPtr(ProcessInformation) : nullptr;
    auto* HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    auto WriteRetLen = [&](ULONG Val) {
        if (!ReturnLength) return;
        if (HostRetLen) *HostRetLen = Val;
        else if (Engine) uc_mem_write(Engine, (uint64_t)ReturnLength, &Val, sizeof(ULONG));
    };
    auto WriteOut = [&](const void* Src, ULONG Len) -> bool {
        if (Len == 0) return true;
        if (HostProcInfo) {
            memcpy(HostProcInfo, Src, Len);
            return true;
        }
        return Engine && uc_mem_write(Engine, (uint64_t)ProcessInformation, Src, Len) == UC_ERR_OK;
    };

    if (!ProcessHandle) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE
    }

    uint64_t RawH = (uint64_t)(uintptr_t)ProcessHandle;
    uint64_t ProcUc = 0;
    if (RawH == ~0ULL || RawH == 0xFFFFFFFFULL) {
        ProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
    } else {
        ProcUc = LookupSyntheticProcessByHandle(ProcessHandle);
    }
    if (!ProcUc) {
        Logger::Log("{YEL}\tNtQueryInformationProcess: rejecting non-guest handle %p -> STATUS_INVALID_HANDLE{RESET}\n",
            ProcessHandle);
        return (NTSTATUS)0xC0000008L; // Never query real host processes or KEVLAR.exe
    }

    auto* HostProc = (_EPROCESS*)UnicornMem::UcToHost(ProcUc);
    HANDLE PidH = HostProc ? OsLayout::GetProcessId(HostProc) : nullptr;
    HANDLE PPidH = HostProc ? OsLayout::GetParentProcessId(HostProc) : nullptr;
    _PEB* PebPtr = HostProc ? OsLayout::GetProcessPeb(HostProc) : nullptr;
    int64_t RawCt = HostProc ? OsLayout::GetProcessCreateTime(HostProc) : 0;
    uint64_t Pid = PidH ? (uint64_t)(uintptr_t)PidH : 4ULL;
    uint64_t ParentPid = PPidH
        ? (uint64_t)(uintptr_t)PPidH
        : ((Pid == 4ULL) ? 0ULL : 4ULL);
    uint64_t PebUc = PebPtr ? (uint64_t)PebPtr : 0ULL;
    int64_t CreateTime = (RawCt > 0) ? RawCt : GetBootSystemTime100Ns();
    uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
    uint64_t Affinity = (CpuCnt >= 64) ? ~0ULL : ((1ULL << CpuCnt) - 1ULL);

    ULONG InfoCls = (ULONG)(uintptr_t)ProcessInformationClass;

    if (InfoCls == 0x1B || InfoCls == 0x2B) { // ProcessImageFileName / ProcessImageFileNameWin32
        std::wstring WideName = L"ntoskrnl.exe";
        const char* ImgName = HostProc ? OsLayout::GetProcessImageFileName(HostProc) : nullptr;
        if (ImgName && ImgName[0] != '\0' &&
            _stricmp(ImgName, "System") != 0) {
            WideName.clear();
            for (int I = 0; I < 15 && ImgName[I] != '\0'; ++I) {
                WideName.push_back((wchar_t)(unsigned char)ImgName[I]);
            }
        }
        std::wstring ImgPath = (InfoCls == 0x2B)
            ? GetHostSystem32FilePathW(WideName.c_str())
            : (std::wstring(L"\\Device\\HarddiskVolume3\\Windows\\System32\\") + WideName);
        USHORT ByteLen = (USHORT)(ImgPath.size() * sizeof(wchar_t));
        ULONG RequiredSize = (ULONG)(sizeof(UNICODE_STRING) + ByteLen + sizeof(wchar_t));
        WriteRetLen(RequiredSize);
        if (ProcessInformationLength < RequiredSize) {
            return (NTSTATUS)0xC0000004L;
        }
        if (!ProcessInformation) {
            return (NTSTATUS)0xC000000DL;
        }
        std::vector<uint8_t> Tmp(RequiredSize, 0);
        auto* Us = (UNICODE_STRING*)Tmp.data();
        Us->Length = ByteLen;
        Us->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
        Us->Buffer = (PWSTR)((uint64_t)ProcessInformation + sizeof(UNICODE_STRING));
        memcpy(Tmp.data() + sizeof(UNICODE_STRING), ImgPath.c_str(), ByteLen + sizeof(wchar_t));
        if (!WriteOut(Tmp.data(), RequiredSize))
            return (NTSTATUS)0xC0000005L;
        return 0;
    }

    switch (InfoCls) {
    case 0x00: { // ProcessBasicInformation (48 bytes on x64)
        constexpr ULONG kReq = 48u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        if (!ProcessInformation) return (NTSTATUS)0xC0000005L;
        uint8_t Pbi[48] = {};
        WriteLe<int32_t>(Pbi + 0x00, static_cast<int32_t>(0x103));      // STILL_ACTIVE
        WriteLe<uint64_t>(Pbi + 0x08, static_cast<uint64_t>(PebUc));      // Guest PEB VA (0 for System, guest user VA for synthetic procs)
        WriteLe<uint64_t>(Pbi + 0x10, static_cast<uint64_t>(Affinity));   // AffinityMask matching GetVirtualProcessorCount()
        WriteLe<int32_t>(Pbi + 0x18, static_cast<int32_t>(8));          // BasePriority
        WriteLe<uint64_t>(Pbi + 0x20, static_cast<uint64_t>(Pid));        // UniqueProcessId (never KEVLAR.exe host PID)
        WriteLe<uint64_t>(Pbi + 0x28, static_cast<uint64_t>(ParentPid));  // InheritedFromUniqueProcessId
        return WriteOut(Pbi, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x01: { // ProcessQuotaLimits (88 bytes on x64)
        constexpr ULONG kReq = 88u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint8_t Quota[88] = {};
        return WriteOut(Quota, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x03: { // ProcessVmCounters (88 bytes on x64)
        constexpr ULONG kReq = 88u;
        WriteRetLen(kReq);
        if (ProcessInformationLength < 80u) return (NTSTATUS)0xC0000004L;
        uint8_t Vm[88] = {};
        WriteLe<uint64_t>(Vm + 0x00, static_cast<uint64_t>(0x10000000ULL));
        WriteLe<uint64_t>(Vm + 0x08, static_cast<uint64_t>(0x08000000ULL));
        WriteLe<uint64_t>(Vm + 0x18, static_cast<uint64_t>(0x02000000ULL));
        WriteLe<uint64_t>(Vm + 0x20, static_cast<uint64_t>(0x01800000ULL));
        ULONG CopySz = (ProcessInformationLength >= 88u) ? 88u : 80u;
        WriteRetLen(CopySz);
        return WriteOut(Vm, CopySz) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x04: { // ProcessTimes (KERNEL_USER_TIMES: 32 bytes)
        constexpr ULONG kReq = 32u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        int64_t Elapsed = ComputeVirtualElapsed100Ns();
        if (Elapsed < 0) Elapsed = 0;
        int64_t Times[4] = {
            CreateTime,
            0,
            Elapsed / 4,
            (Pid > 4ULL) ? (Elapsed / 8) : 0
        };
        return WriteOut(Times, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x07: { // ProcessDebugPort (8 bytes)
        constexpr ULONG kReq = 8u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint64_t Port = KevlarGlobal::SyntheticDebugPort;
        return WriteOut(&Port, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x0C:   // ProcessDefaultHardErrorMode (4 bytes)
    case 0x16:   // ProcessExecuteFlags (4 bytes)
    case 0x1D:   // ProcessBreakOnTermination (4 bytes)
    case 0x4B: { // ProcessSubsystemInformation (4 bytes)
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint32_t Val = (InfoCls == 0x0C) ? 1u : 0u;
        return WriteOut(&Val, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x14: { // ProcessHandleCount (4 or 8 bytes: PROCESS_HANDLE_INFORMATION is 8 bytes on Win8+)
        ULONG Req = (ProcessInformationLength == 4u) ? 4u : 8u;
        WriteRetLen(Req);
        if (ProcessInformationLength != 4u && ProcessInformationLength != 8u) return (NTSTATUS)0xC0000004L;
        uint32_t Counts[2] = { 128u, 160u };
        return WriteOut(Counts, Req) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x18: { // ProcessSessionInformation (4 bytes: PROCESS_SESSION_INFORMATION)
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint32_t SessionId = (Pid <= 4ULL) ? 0u : 1u;
        return WriteOut(&SessionId, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x1A: { // ProcessWow64Information (8 bytes: PPEB32 or 0)
        constexpr ULONG kReq = 8u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint64_t WowPeb32 = 0ULL;
        if (HostProc && OsLayout::GetProcessWoW64(HostProc)) {
            WowPeb32 = (uint64_t)h_PsGetProcessWow64Process((_EPROCESS*)ProcUc);
        }
        return WriteOut(&WowPeb32, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x1E: { // ProcessDebugObjectHandle (8 bytes -> STATUS_PORT_NOT_SET)
        if (ProcessInformationLength != 8u) {
            WriteRetLen(8u);
            return (NTSTATUS)0xC0000004L;
        }
        WriteRetLen(0);
        uint64_t Zero = 0;
        WriteOut(&Zero, 8u);
        return (NTSTATUS)0xC0000353L;
    }
    case 0x1F: { // ProcessDebugFlags (4 bytes -> 1 = NoDebugInherit)
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint32_t Flags = 1u;
        return WriteOut(&Flags, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x24: { // ProcessCookie (4 bytes)
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint32_t Cookie = 0x5A39C4E1u ^ (uint32_t)Pid;
        return WriteOut(&Cookie, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x2C: { // ProcessImageInformation (SECTION_IMAGE_INFORMATION: 64 bytes on x64)
        constexpr ULONG kReq = 64u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint8_t Sii[64] = {};
        uint64_t Base = (uint64_t)h_PsGetProcessSectionBaseAddress((void*)ProcUc);
        WriteLe<uint64_t>(Sii + 0x00, static_cast<uint64_t>(Base + 0x1000ULL)); // TransferAddress
        WriteLe<uint64_t>(Sii + 0x10, static_cast<uint64_t>(0x100000ULL));      // MaximumStackSize
        WriteLe<uint64_t>(Sii + 0x18, static_cast<uint64_t>(0x10000ULL));       // CommittedStackSize
        WriteLe<uint32_t>(Sii + 0x20, static_cast<uint32_t>((Pid <= 4ULL) ? 1u : 2u)); // SubsystemType
        WriteLe<uint16_t>(Sii + 0x26, static_cast<uint16_t>(10u));              // MajorSubsystemVersion
        WriteLe<uint16_t>(Sii + 0x30, static_cast<uint16_t>((HostProc && OsLayout::GetProcessWoW64(HostProc)) ? 0x014Cu : 0x8664u));
        return WriteOut(Sii, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x3D: { // ProcessProtectionInformation (PS_PROTECTION: 1 byte)
        constexpr ULONG kReq = 1u;
        WriteRetLen(kReq);
        if (ProcessInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint8_t Prot = HostProc ? OsLayout::GetProcessProtectionLevel(HostProc) : 0u;
        return WriteOut(&Prot, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    default:
        WriteRetLen(0);
        Logger::Log("{YEL}\tNtQueryInformationProcess: unhandled class 0x%x for guest proc 0x%llx -> STATUS_INVALID_INFO_CLASS{RESET}\n",
            InfoCls, ProcUc);
        return (NTSTATUS)0xC0000003L;
    }
}

namespace {
std::atomic<bool> gPrimaryThreadHiddenFromDebugger{ false };
}

NTSTATUS h_NtSetInformationThread(
    HANDLE ThreadHandle, uint32_t ThreadInformationClass, PVOID ThreadInformation, ULONG ThreadInformationLength)
{
    uint64_t EthUc = 0, Tid = 0;
    ThreadContext* ThrCtx = nullptr;
    if (!LookupSyntheticThreadByHandle(ThreadHandle, EthUc, Tid, &ThrCtx)) {
        return (NTSTATUS)0xC0000008L; // STATUS_INVALID_HANDLE (never mutate KEVLAR.exe host threads)
    }
    if (ThreadInformationClass == 0x11u) { // ThreadHideFromDebugger
        if (ThreadInformation != nullptr || ThreadInformationLength != 0) {
            return (NTSTATUS)0xC0000004L; // STATUS_INFO_LENGTH_MISMATCH (Windows requires NULL/0!)
        }
        if (ThrCtx) ThrCtx->HideFromDebugger.store(true, std::memory_order_release);
        else gPrimaryThreadHiddenFromDebugger.store(true, std::memory_order_release);
        return 0;
    }
    if (ThreadInformationClass == 0x03u || ThreadInformationClass == 0x04u ||
        ThreadInformationClass == 0x0Eu || ThreadInformationClass == 0x21u || ThreadInformationClass == 0x26u) {
        return 0;
    }
    return (NTSTATUS)0xC0000003L;
}

NTSTATUS h_NtQueryInformationThread(
    HANDLE ThreadHandle, uint32_t ThreadInformationClass, PVOID ThreadInformation,
    ULONG ThreadInformationLength, PULONG ReturnLength)
{
    auto* Engine = UnicornThread::GetCurrentEngine();
    if (!Engine) Engine = UnicornEmu::PrimaryEngine;
    auto* HostInfo = ThreadInformation ? (uint8_t*)UcPtr(ThreadInformation) : nullptr;
    auto* HostRetLen = ReturnLength ? UcPtr(ReturnLength) : nullptr;
    auto WriteRetLen = [&](ULONG Val) {
        if (!ReturnLength) return;
        if (HostRetLen) *HostRetLen = Val;
        else if (Engine) uc_mem_write(Engine, (uint64_t)ReturnLength, &Val, sizeof(ULONG));
    };
    auto WriteOut = [&](const void* Src, ULONG Len) -> bool {
        if (Len == 0) return true;
        if (HostInfo) { memcpy(HostInfo, Src, Len); return true; }
        return Engine && uc_mem_write(Engine, (uint64_t)ThreadInformation, Src, Len) == UC_ERR_OK;
    };

    uint64_t EthUc = 0, Tid = 0;
    ThreadContext* ThrCtx = nullptr;
    if (!LookupSyntheticThreadByHandle(ThreadHandle, EthUc, Tid, &ThrCtx)) {
        return (NTSTATUS)0xC0000008L; // Never query KEVLAR.exe host threads
    }

    const auto* HostEth = EthUc ? (const _ETHREAD*)UnicornMem::UcToHost(EthUc) : nullptr;
    HANDLE EthPid = HostEth ? OsLayout::GetThreadCidProcess(HostEth) : nullptr;
    uint64_t Pid = EthPid ? (uint64_t)(uintptr_t)EthPid : 4ULL;
    uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
    uint64_t Affinity = (CpuCnt >= 64) ? ~0ULL : ((1ULL << CpuCnt) - 1ULL);

    switch (ThreadInformationClass) {
    case 0x00: { // ThreadBasicInformation (48 bytes on x64)
        constexpr ULONG kReq = 48u;
        WriteRetLen(kReq);
        if (ThreadInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        if (!ThreadInformation) return (NTSTATUS)0xC0000005L;
        uint8_t Tbi[48] = {};
        NTSTATUS ExitSt = ThrCtx
            ? (ThrCtx->Finished.load(std::memory_order_acquire) ? ThrCtx->ExitStatus : 0x103)
            : 0x103;
        WriteLe<int32_t>(Tbi + 0x00, static_cast<int32_t>(ExitSt));
        WriteLe<uint64_t>(Tbi + 0x08, static_cast<uint64_t>(0ULL)); // TebBaseAddress (0 for system threads)
        WriteLe<uint64_t>(Tbi + 0x10, static_cast<uint64_t>(Pid));  // ClientId.UniqueProcess
        WriteLe<uint64_t>(Tbi + 0x18, static_cast<uint64_t>(Tid));  // ClientId.UniqueThread
        WriteLe<uint64_t>(Tbi + 0x20, static_cast<uint64_t>(Affinity));
        WriteLe<int32_t>(Tbi + 0x28, static_cast<int32_t>(9));     // Priority
        WriteLe<int32_t>(Tbi + 0x2C, static_cast<int32_t>(8));     // BasePriority
        return WriteOut(Tbi, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x01: { // ThreadTimes (KERNEL_USER_TIMES: 32 bytes)
        constexpr ULONG kReq = 32u;
        WriteRetLen(kReq);
        if (ThreadInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        int64_t Elapsed = ComputeVirtualElapsed100Ns();
        if (Elapsed < 0) Elapsed = 0;
        int64_t Times[4] = { GetBootSystemTime100Ns(), 0, Elapsed / 8, 0 };
        return WriteOut(Times, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x09: { // ThreadQuerySetWin32StartAddress (8 bytes)
        constexpr ULONG kReq = 8u;
        WriteRetLen(kReq);
        if (ThreadInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        if (!ThreadInformation) return (NTSTATUS)0xC0000005L;
        uint64_t StartVa = (ThrCtx && ThrCtx->StartRoutine)
            ? ThrCtx->StartRoutine
            : (DRIVER_BASE_UC + (KevlarGlobal::LayoutSpans.TextStartRva ? KevlarGlobal::LayoutSpans.TextStartRva : 0x1000ULL));
        return WriteOut(&StartVa, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x0E:   // ThreadPriorityBoost
    case 0x10:   // ThreadIsIoPending
    case 0x12:   // ThreadBreakOnTermination
    case 0x21: { // ThreadIdealProcessorEx
        constexpr ULONG kReq = 4u;
        WriteRetLen(kReq);
        if (ThreadInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        uint32_t Val = 0u;
        return WriteOut(&Val, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x11: { // ThreadHideFromDebugger (1 byte BOOLEAN)
        constexpr ULONG kReq = 1u;
        WriteRetLen(kReq);
        if (ThreadInformationLength != kReq) return (NTSTATUS)0xC0000004L;
        if (!ThreadInformation) return (NTSTATUS)0xC0000005L;
        uint8_t Hidden = (ThrCtx ? ThrCtx->HideFromDebugger.load(std::memory_order_acquire)
                                 : gPrimaryThreadHiddenFromDebugger.load(std::memory_order_acquire)) ? 1u : 0u;
        return WriteOut(&Hidden, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    case 0x26: { // ThreadNameInformation / ThreadDescription (UNICODE_STRING)
        constexpr ULONG kReq = (ULONG)sizeof(UNICODE_STRING);
        WriteRetLen(kReq);
        if (ThreadInformationLength < kReq) return (NTSTATUS)0xC0000004L;
        UNICODE_STRING Empty = {};
        return WriteOut(&Empty, kReq) ? 0 : (NTSTATUS)0xC0000005L;
    }
    default:
        WriteRetLen(0);
        return (NTSTATUS)0xC0000003L;
    }
}
