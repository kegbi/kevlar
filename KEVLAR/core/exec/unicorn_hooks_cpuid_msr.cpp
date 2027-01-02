#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/whp_backend.h"
#include "core/exec/whp_dynload.h"
#include "core/exec/whp_partition.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include "core/exception/seh_dispatch.h"
#include "core/diagnostics/diag_center.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <intrin.h>

namespace {

void FillBrandString(uint32_t Leaf32, const char* Brand, int CpuInfo[4]) {
    char BrandBuf[49] = {};
    if (Brand) {
        size_t Len = strlen(Brand);
        if (Len > 48) Len = 48;
        memcpy(BrandBuf, Brand, Len);
    }
    const size_t Off = (Leaf32 == 0x80000002u) ? 0 : (Leaf32 == 0x80000003u ? 16 : 32);
    memcpy(CpuInfo, BrandBuf + Off, 16);
}

void FillHermeticCpuidLeaf(
    uint32_t Leaf32,
    uint32_t SubLeaf32,
    bool EffIsAmd,
    uint32_t VirtCpuCount,
    uint32_t CurrentCpuIdx,
    int CpuInfo[4])
{
    CpuInfo[0] = 0;
    CpuInfo[1] = 0;
    CpuInfo[2] = 0;
    CpuInfo[3] = 0;
    const uint32_t ClampedLogical = (VirtCpuCount > 255u) ? 255u : VirtCpuCount;
    const uint32_t Apic8 = CurrentCpuIdx & 0xFFu;

    if (!EffIsAmd) {
        // Hermetic synthetic Intel baseline (never exposes host CPU identity/stepping/caches).
        switch (Leaf32) {
        case 0x00u:
            CpuInfo[0] = 0x20;
            CpuInfo[1] = 0x756E6547; // "Genu"
            CpuInfo[2] = 0x6C65746E; // "ntel"
            CpuInfo[3] = 0x49656E69; // "ineI"
            break;
        case 0x01u:
            CpuInfo[0] = 0x00090672; // Generic Alder Lake stepping
            CpuInfo[1] = (int)((Apic8 << 24) | (ClampedLogical << 16) | (8u << 8));
            CpuInfo[2] = (int)0x7FFAF3BFu; // SSE3..SSE4.2, AES, XSAVE, OSXSAVE, AVX, FMA, F16C, RDRAND; HV=0
            CpuInfo[3] = (int)0xBFEBFBFFu;
            break;
        case 0x02u:
            CpuInfo[0] = 0x00FEFF01;
            CpuInfo[1] = 0x000000F0;
            break;
        case 0x04u:
            if (SubLeaf32 == 0u) { CpuInfo[0] = 0x1C004121; CpuInfo[1] = 0x02C0003F; CpuInfo[2] = 0x0000003F; } // L1D 48K
            else if (SubLeaf32 == 1u) { CpuInfo[0] = 0x1C004122; CpuInfo[1] = 0x01C0003F; CpuInfo[2] = 0x0000003F; } // L1I 32K
            else if (SubLeaf32 == 2u) { CpuInfo[0] = 0x1C004143; CpuInfo[1] = 0x0240003F; CpuInfo[2] = 0x000007FF; } // L2 1.25M
            else if (SubLeaf32 == 3u) { CpuInfo[0] = 0x1C03C163; CpuInfo[1] = 0x02C0003F; CpuInfo[2] = 0x00007FFF; } // L3 25M
            break;
        case 0x06u:
            CpuInfo[0] = 0x00000004; // ARAT
            CpuInfo[1] = 2;
            CpuInfo[2] = 0x00000001; // APERF/MPERF
            break;
        case 0x07u:
            if (SubLeaf32 == 0u) {
                CpuInfo[0] = 0;
                // Omit SMAP (bit 20) to stay coherent with CR4.SMAP=0.
                CpuInfo[1] = (int)(0x029C67AFu & ~(1u << 20));
            }
            break;
        case 0x14u:
            if (SubLeaf32 == 0u) { CpuInfo[0] = 1; CpuInfo[1] = 0x0000000F; CpuInfo[2] = 0x00000006; }
            else if (SubLeaf32 == 1u) { CpuInfo[0] = 0x02490002; }
            break;
        case 0x15u: {
            const uint64_t TscHz = GetVirtualTscHz();
            const uint32_t CrystalHz = 25000000u;
            uint32_t Numer = (uint32_t)((TscHz * 2ULL) / (uint64_t)CrystalHz);
            if (Numer < 20u) Numer = 240u;
            CpuInfo[0] = 2; CpuInfo[1] = (int)Numer; CpuInfo[2] = (int)CrystalHz;
            break;
        }
        case 0x16u: {
            uint32_t BaseMhz = (uint32_t)(GetVirtualTscHz() / 1000000ULL);
            if (BaseMhz < 500u) BaseMhz = 3000u;
            CpuInfo[0] = (int)BaseMhz; CpuInfo[1] = (int)(BaseMhz + 1600u); CpuInfo[2] = 100;
            break;
        }
        case 0x80000000u:
            CpuInfo[0] = (int)0x80000008u;
            break;
        case 0x80000001u:
            CpuInfo[2] = 0x00000121; // LAHF|LZCNT|PREFETCHW
            CpuInfo[3] = 0x2C100800; // SYSCALL|NX|PDPE1GB|RDTSCP|LM
            break;
        case 0x80000002u:
        case 0x80000003u:
        case 0x80000004u:
            FillBrandString(Leaf32, "Intel(R) Core(TM) i7-12700K", CpuInfo);
            break;
        case 0x80000006u:
            CpuInfo[2] = 0x01006040;
            break;
        case 0x80000007u:
            CpuInfo[3] = 0x00000100; // Invariant TSC
            break;
        case 0x80000008u:
            CpuInfo[0] = 0x0000302E; // 46-bit phys / 48-bit virt
            break;
        default:
            break;
        }
        return;
    }

    // Hermetic synthetic AMD baseline (used when profile requests AuthenticAMD without explicit leaves).
    switch (Leaf32) {
    case 0x00u:
        CpuInfo[0] = 0x10;
        CpuInfo[1] = 0x68747541; // "Auth"
        CpuInfo[2] = 0x444D4163; // "cAMD"
        CpuInfo[3] = 0x69746E65; // "enti"
        break;
    case 0x01u:
        CpuInfo[0] = 0x00A20F10;
        CpuInfo[1] = (int)((Apic8 << 24) | (ClampedLogical << 16) | (8u << 8));
        CpuInfo[2] = (int)0x7ED8320Bu;
        CpuInfo[3] = (int)0x178BFBFFu;
        break;
    case 0x06u:
        CpuInfo[0] = 0x00000004;
        CpuInfo[2] = 0x00000001;
        break;
    case 0x07u:
        if (SubLeaf32 == 0u) {
            // Omit SMAP (bit 20) to stay coherent with CR4.SMAP=0.
            CpuInfo[1] = (int)(0x219C97A9u & ~(1u << 20));
        }
        break;
    case 0x80000000u:
        CpuInfo[0] = (int)0x8000001Eu;
        CpuInfo[1] = 0x68747541;
        CpuInfo[2] = 0x444D4163;
        CpuInfo[3] = 0x69746E65;
        break;
    case 0x80000001u:
        CpuInfo[0] = 0x00A20F10;
        CpuInfo[2] = 0x00000723; // LAHF|CMP_LEGACY|ABM|SSE4A|PREFETCHW (SVM=0)
        CpuInfo[3] = 0x2FD3FBFF; // NX|PDPE1GB|RDTSCP|LM
        break;
    case 0x80000002u:
    case 0x80000003u:
    case 0x80000004u:
        FillBrandString(Leaf32, "AMD Ryzen 7 5800X 8-Core Processor", CpuInfo);
        break;
    case 0x80000005u:
        CpuInfo[0] = (int)0xFF40FF40u;
        CpuInfo[1] = (int)0xFF40FF40u;
        CpuInfo[2] = (int)0x20080140u;
        CpuInfo[3] = (int)0x20080140u;
        break;
    case 0x80000006u:
        CpuInfo[0] = (int)0x20004200u;
        CpuInfo[1] = (int)0x60004200u;
        CpuInfo[2] = (int)0x02006140u;
        CpuInfo[3] = (int)0x00809140u;
        break;
    case 0x80000007u:
        CpuInfo[3] = 0x00000100;
        break;
    case 0x80000008u:
        CpuInfo[0] = 0x00003030;
        CpuInfo[2] = (int)(VirtCpuCount > 0 ? VirtCpuCount - 1u : 0u);
        break;
    default:
        break;
    }
}

} // namespace

void UnicornEmu::Hooks::OnCpuid(uc_engine* Uc, void* UserData) {
    uint64_t Rax = 0, Rcx = 0, Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RAX, &Rax);
    uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    int CpuInfo[4] = { 0 };
    uint32_t Leaf32 = (uint32_t)Rax;
    uint32_t SubLeaf32 = (uint32_t)Rcx;
    bool UsesSubleaf = (Leaf32 == 0x04 || Leaf32 == 0x07 || Leaf32 == 0x0B || Leaf32 == 0x0D ||
                        Leaf32 == 0x0F || Leaf32 == 0x10 || Leaf32 == 0x12 || Leaf32 == 0x14 ||
                        Leaf32 == 0x17 || Leaf32 == 0x18 || Leaf32 == 0x1B || Leaf32 == 0x1D ||
                        Leaf32 == 0x1E || Leaf32 == 0x1F || Leaf32 == 0x8000001D ||
                        Leaf32 == 0x80000020 || Leaf32 == 0x80000026);
    const bool UseHostCpuid = KevlarGlobal::HostCpuidPassthrough;
    if (UseHostCpuid) {
        __cpuidex(CpuInfo, (int)Rax, UsesSubleaf ? (int)Rcx : 0);
    }
    uint64_t DriverRva = Rip - DRIVER_BASE_UC;

    std::string HostVendorStorage;
    uint32_t HostMaxBasicLeaf = 0x20u;
    uint32_t HostMaxExtLeaf = 0x80000008u;
    if (UseHostCpuid) {
        static const std::string sHostVendor = []() {
            int HostLeaf0[4] = { 0 };
            __cpuid(HostLeaf0, 0);
            char HostVendorBuf[13] = {};
            memcpy(HostVendorBuf + 0, &HostLeaf0[1], 4);
            memcpy(HostVendorBuf + 4, &HostLeaf0[3], 4);
            memcpy(HostVendorBuf + 8, &HostLeaf0[2], 4);
            return std::string(HostVendorBuf, 12);
        }();
        static const uint32_t sHostMaxBasicLeaf = []() {
            int HostLeaf0[4] = { 0 };
            __cpuid(HostLeaf0, 0);
            return (uint32_t)HostLeaf0[0];
        }();
        static const uint32_t sHostMaxExtLeaf = []() {
            int HostExt0[4] = { 0 };
            __cpuid(HostExt0, (int)0x80000000u);
            return (uint32_t)HostExt0[0];
        }();
        HostVendorStorage = sHostVendor;
        HostMaxBasicLeaf = sHostMaxBasicLeaf;
        HostMaxExtLeaf = sHostMaxExtLeaf;
    } else {
        HostVendorStorage = "GenuineIntel";
    }
    const std::string& HostVendor = HostVendorStorage;
    const bool HostIsIntel = (HostVendor == "GenuineIntel");
    const bool HostIsAmd = (HostVendor == "AuthenticAMD");

    const auto& Prof = KevlarTelemetry::GetProfileRef();
    std::string_view EffVendor = UseHostCpuid ? std::string_view(HostVendor) : std::string_view("GenuineIntel");
    if (Prof.Loaded && Prof.CpuVendor.size() >= 12) {
        EffVendor = std::string_view(Prof.CpuVendor).substr(0, 12);
    } else if (IntelCpuSpoofEnabled) {
        EffVendor = "GenuineIntel";
    }
    const bool EffIsIntel = (EffVendor == "GenuineIntel");
    const bool EffIsAmd = (EffVendor == "AuthenticAMD");
    const bool HvPresent = (Prof.Loaded && Prof.HypervisorPresentSet) ? Prof.HypervisorPresent : false;

    uint32_t VirtCpuCount = KevlarGlobal::GetVirtualProcessorCount();
    if (VirtCpuCount == 0) VirtCpuCount = 1;
    uint32_t CurrentCpuIdx = 0;
    {
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            if (const auto* HostPrcbNum = (const uint32_t*)UnicornMem::UcToHost(GsBase + 0x1A4ULL)) {
                CurrentCpuIdx = (*HostPrcbNum) % VirtCpuCount;
            }
        }
    }

    if (!UseHostCpuid) {
        FillHermeticCpuidLeaf(Leaf32, SubLeaf32, EffIsAmd, VirtCpuCount, CurrentCpuIdx, CpuInfo);
    }

    const int PreCpuidInfo[4] = { CpuInfo[0], CpuInfo[1], CpuInfo[2], CpuInfo[3] };

    uint32_t MaxBasicLeaf = UseHostCpuid ? HostMaxBasicLeaf : (EffIsAmd ? 0x10u : 0x20u);
    uint32_t MaxExtLeaf = UseHostCpuid ? HostMaxExtLeaf : (EffIsAmd ? 0x8000001Eu : 0x80000008u);
    if (IntelCpuSpoofEnabled && (!Prof.Loaded || EffIsIntel)) {
        MaxBasicLeaf = 0x20u;
        MaxExtLeaf = 0x80000008u;
    }
    if (Prof.Loaded) {
        auto L0 = Prof.CpuidLeaves.find(0u);
        if (L0 != Prof.CpuidLeaves.end() && L0->second[0] != 0) MaxBasicLeaf = L0->second[0];
        auto LE0 = Prof.CpuidLeaves.find(0x80000000u);
        if (LE0 != Prof.CpuidLeaves.end() && LE0->second[0] >= 0x80000000u) MaxExtLeaf = LE0->second[0];
    }
    if (EffIsAmd && !HostIsAmd && MaxBasicLeaf > 0x10u) MaxBasicLeaf = 0x10u;
    if (EffIsIntel && !HostIsIntel && MaxExtLeaf > 0x80000008u) MaxExtLeaf = 0x80000008u;

    if (DiagnosticHooksEnabled) {
        const char* LeafName = "unknown";
        switch ((uint32_t)Rax) {
        case 0x00: LeafName = "MaxLeaf+VendorID"; break;
        case 0x01: LeafName = "VersionInfo+Features"; break;
        case 0x02: LeafName = "CacheDescriptors"; break;
        case 0x03: LeafName = "SerialNumber"; break;
        case 0x04: LeafName = "CacheParams"; break;
        case 0x05: LeafName = "MONITOR/MWAIT"; break;
        case 0x06: LeafName = "ThermalPower"; break;
        case 0x07: LeafName = "ExtendedFeatures"; break;
        case 0x09: LeafName = "DirectCacheAccess"; break;
        case 0x0A: LeafName = "PerfMonitoring"; break;
        case 0x0B: LeafName = "ExtTopology"; break;
        case 0x0D: LeafName = "XSAVE"; break;
        case 0x0F: LeafName = "QoSMonitoring"; break;
        case 0x10: LeafName = "QoSEnforcement"; break;
        case 0x12: LeafName = "SGX"; break;
        case 0x14: LeafName = "ProcessorTrace"; break;
        case 0x15: LeafName = "TSC/CoreCrystal"; break;
        case 0x16: LeafName = "ProcessorFreq"; break;
        case 0x17: LeafName = "SoCVendor"; break;
        case 0x18: LeafName = "TLBDeterministic"; break;
        case 0x1A: LeafName = "HybridInfo"; break;
        case 0x40000000: LeafName = "HV_MaxLeaf+VendorID"; break;
        case 0x40000001: LeafName = "HV_InterfaceID"; break;
        case 0x40000002: LeafName = "HV_OSIdentity"; break;
        case 0x40000003: LeafName = "HV_Features"; break;
        case 0x40000004: LeafName = "HV_ImplLimits"; break;
        case 0x40000005: LeafName = "HV_ImplHW"; break;
        case 0x40000006: LeafName = "HV_NestedFeatures"; break;
        case 0x80000000: LeafName = "ExtMaxLeaf"; break;
        case 0x80000001: LeafName = "ExtFeatures"; break;
        case 0x80000002: LeafName = "BrandString[0]"; break;
        case 0x80000003: LeafName = "BrandString[1]"; break;
        case 0x80000004: LeafName = "BrandString[2]"; break;
        case 0x80000005: LeafName = "L1Cache+TLB"; break;
        case 0x80000006: LeafName = "L2Cache"; break;
        case 0x80000007: LeafName = "APM+InvariantTSC"; break;
        case 0x80000008: LeafName = "AddrSizes+Features"; break;
        case 0x8FFFFFFF: LeafName = "AMD_EasterEgg"; break;
        }
        Logger::Log("{RED}[CPUID] leaf=0x%x (%s) subleaf=0x%x @ RIP=0x%llx (drv+0x%llx){RESET}\n",
            (uint32_t)Rax, LeafName, (uint32_t)Rcx, Rip, DriverRva);
        Logger::Log("{RED}  [PRE-SPOOF]  EAX=0x%08x EBX=0x%08x ECX=0x%08x EDX=0x%08x{RESET}\n",
            CpuInfo[0], CpuInfo[1], CpuInfo[2], CpuInfo[3]);
    }

    if (IntelCpuSpoofEnabled && (!Prof.Loaded || EffIsIntel)) {
        if (Leaf32 == 0) {
            CpuInfo[0] = 0x20;
            CpuInfo[1] = 0x756E6547;
            CpuInfo[2] = 0x6C65746E;
            CpuInfo[3] = 0x49656E69;
        } else if (Leaf32 == 1) {
            CpuInfo[0] = 0x000B0671;
            CpuInfo[1] = (CpuInfo[1] & 0x0000FFFF) | 0x10100000;
            CpuInfo[2] |= (1 << 0) | (1 << 9) | (1 << 19) | (1 << 20) | (1 << 23) | (1 << 25) | (1 << 26) | (1 << 27);
            CpuInfo[3] |= (1 << 0) | (1 << 25) | (1 << 26);
        } else if (Leaf32 == 7 && SubLeaf32 == 0) {
            CpuInfo[1] |= (1 << 25);
        }
        static const char IntelBrand[] = "13th Gen Intel(R) Core(TM) i9-13900K";
        if (Leaf32 == 0x80000002) { memset(CpuInfo, 0, 16); memcpy(CpuInfo, IntelBrand, 16); }
        if (Leaf32 == 0x80000003) { memset(CpuInfo, 0, 16); memcpy(CpuInfo, IntelBrand + 16, 16); }
        if (Leaf32 == 0x80000004) { memset(CpuInfo, 0, 16); size_t Rem = strlen(IntelBrand) - 32; if (Rem > 16) Rem = 16; memcpy(CpuInfo, IntelBrand + 32, Rem); }
        if (Leaf32 == 0x80000000) { CpuInfo[0] = 0x80000008; }
        if (Leaf32 == 0x15) {
            uint64_t TscHz = GetVirtualTscHz();
            uint32_t CrystalHz = 25000000u;
            uint32_t Numer = (uint32_t)((TscHz * 2ULL) / (uint64_t)CrystalHz);
            if (Numer < 20u) Numer = 240u;
            CpuInfo[0] = 2; CpuInfo[1] = (int)Numer; CpuInfo[2] = (int)CrystalHz; CpuInfo[3] = 0;
        }
        if (Leaf32 == 0x16) {
            uint32_t BaseMhz = (uint32_t)(GetVirtualTscHz() / 1000000ULL);
            if (BaseMhz < 500u) BaseMhz = 3000u;
            CpuInfo[0] = (int)BaseMhz; CpuInfo[1] = 5800; CpuInfo[2] = 100; CpuInfo[3] = 0;
        }
        if (Leaf32 == 0x14 && SubLeaf32 == 0) {
            CpuInfo[0] = 1; CpuInfo[1] = 0x0000000F; CpuInfo[2] = 0x00000006; CpuInfo[3] = 0;
        }
        if (Leaf32 == 0x14 && SubLeaf32 == 1) {
            CpuInfo[0] = 0x02490002; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
        }
    }

    bool HasExplicitProfileLeaf = false;
    if (Prof.Loaded) {
        uint64_t ExactKey = (((uint64_t)Leaf32) << 32) | (uint64_t)SubLeaf32;
        auto SubIt = Prof.CpuidSubLeaves.find(ExactKey);
        if (SubIt == Prof.CpuidSubLeaves.end() && !UsesSubleaf) {
            SubIt = Prof.CpuidSubLeaves.find(((uint64_t)Leaf32) << 32);
        }
        if (SubIt != Prof.CpuidSubLeaves.end()) {
            CpuInfo[0] = (int)SubIt->second[0];
            CpuInfo[1] = (int)SubIt->second[1];
            CpuInfo[2] = (int)SubIt->second[2];
            CpuInfo[3] = (int)SubIt->second[3];
            HasExplicitProfileLeaf = true;
        } else if (!UsesSubleaf || SubLeaf32 == 0 || (Leaf32 >= 0x40000000 && Leaf32 <= 0x4FFFFFFF)) {
            auto LeafIt = Prof.CpuidLeaves.find(Leaf32);
            if (LeafIt != Prof.CpuidLeaves.end()) {
                CpuInfo[0] = (int)LeafIt->second[0];
                CpuInfo[1] = (int)LeafIt->second[1];
                CpuInfo[2] = (int)LeafIt->second[2];
                CpuInfo[3] = (int)LeafIt->second[3];
                HasExplicitProfileLeaf = true;
            }
        }
    }

    // Clamp out-of-range basic/extended leaves and sanitize cross-vendor leaves
    if (!HasExplicitProfileLeaf) {
        if ((Leaf32 > MaxBasicLeaf && Leaf32 < 0x40000000u) ||
            (Leaf32 >= 0x50000000u && Leaf32 < 0x80000000u) ||
            (Leaf32 > MaxExtLeaf)) {
            CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
        } else if (EffIsAmd && !HostIsAmd) {
            if (Leaf32 == 0x00) {
                CpuInfo[0] = (int)MaxBasicLeaf;
            } else if (Leaf32 == 0x02 || Leaf32 == 0x04 || Leaf32 == 0x14 || Leaf32 == 0x15 ||
                       Leaf32 == 0x16 || Leaf32 == 0x18 || Leaf32 == 0x1A || Leaf32 == 0x1F) {
                CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
            }
        } else if (EffIsIntel && !HostIsIntel) {
            if (Leaf32 == 0x80000000u) {
                CpuInfo[0] = (int)MaxExtLeaf;
                CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
            } else if ((Leaf32 >= 0x80000019u && Leaf32 <= 0x80000028u) || Leaf32 == 0x8FFFFFFFu) {
                CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
            }
        }
    }

    if (Leaf32 == 0 && EffVendor.size() == 12) {
        if (!HasExplicitProfileLeaf) CpuInfo[0] = (int)MaxBasicLeaf;
        memcpy(&CpuInfo[1], EffVendor.data() + 0, 4);
        memcpy(&CpuInfo[3], EffVendor.data() + 4, 4);
        memcpy(&CpuInfo[2], EffVendor.data() + 8, 4);
        if (DiagnosticHooksEnabled) {
            Logger::Log("{RED}  [CPUID 0] VendorID: %.*s  MaxLeaf: %d{RESET}\n", (int)EffVendor.size(), EffVendor.data(), CpuInfo[0]);
        }
    }

    const bool WhpAvx = KevlarBackend::IsWhpAvxActiveOnCurrentThread();
    WHV_PROCESSOR_XSAVE_FEATURES WhpXsave{};
    if (WhpAvx) {
        WhpXsave.AsUINT64 = WhpDynLoad::Probe().XsaveFeatures;
    }

    if (Leaf32 == 1) {
        if (HvPresent) CpuInfo[2] |= (int)(1u << 31);
        else CpuInfo[2] &= ~(int)(1u << 31);
        if (!HasExplicitProfileLeaf) {
            // Keep XSAVE/OSXSAVE enabled. Under Unicorn (XCR0=0x3) mask AVX/FMA/F16C;
            // under WHP with host AvxSupport (XCR0=0x7) keep AVX coherent with XGETBV(0).
            CpuInfo[2] |= (1 << 26) | (1 << 27);
            if (!WhpAvx) {
                CpuInfo[2] &= ~((1 << 12) | (1 << 28) | (1 << 29));
            } else if (!WhpXsave.FmaSupport) {
                CpuInfo[2] &= ~(1 << 12);
            }
            uint32_t ClampedLogical = (VirtCpuCount > 255u) ? 255u : VirtCpuCount;
            uint32_t Apic8 = CurrentCpuIdx & 0xFFu;
            CpuInfo[1] = (int)((((uint32_t)CpuInfo[1]) & 0x0000FF00u) |
                               ((CpuInfo[1] & 0xFF) ? (uint32_t)(CpuInfo[1] & 0xFF) : 0u) |
                               (ClampedLogical << 16) |
                               (Apic8 << 24));
            if (((CpuInfo[1] >> 8) & 0xFF) == 0) CpuInfo[1] |= (8 << 8);
            if (VirtCpuCount > 1) CpuInfo[3] |= (1 << 28);
            else CpuInfo[3] &= ~(1 << 28);
        } else {
            // Even with an explicit profile leaf, update current core APIC ID in EBX[31:24]
            uint32_t Apic8 = CurrentCpuIdx & 0xFFu;
            CpuInfo[1] = (int)((((uint32_t)CpuInfo[1]) & 0x00FFFFFFu) | (Apic8 << 24));
        }
    }

    if (Leaf32 == 7 && SubLeaf32 == 0 && !HasExplicitProfileLeaf) {
        // Mask HLE, RTM, ENQCMD, and AVX-512 feature bits (XCR0 never enables opmask/ZMM).
        // Preserve AVX2 (bit 5) only on WHP when XCR0.AVX=1 and host supports AVX2.
        uint32_t ClearEbx = (1u << 4) | (1u << 11) | (1u << 16) | (1u << 17) | (1u << 21) |
                            (1u << 26) | (1u << 27) | (1u << 28) | (1u << 29) | (1u << 30) | (1u << 31);
        if (!(WhpAvx && WhpXsave.Avx2Support)) {
            ClearEbx |= (1u << 5);
        }
        CpuInfo[1] &= ~(int)ClearEbx;
        CpuInfo[2] &= ~((1 << 1) | (1 << 6) | (1 << 9) | (1 << 10) | (1 << 11) | (1 << 12) | (1 << 14));
        CpuInfo[3] &= ~((1 << 2) | (1 << 3) | (1 << 8) | (1 << 23));
    }
    if (Leaf32 == 0x0A && !HasExplicitProfileLeaf && MaxBasicLeaf >= 0x0Au) {
        if (EffIsIntel) {
            // Coherent with RDPMC (4 GP counters 0xC1..0xC4, 3 fixed counters 0x309..0x30B, 48-bit width)
            CpuInfo[0] = 0x07300404;
            CpuInfo[1] = 0;
            CpuInfo[2] = 0;
            CpuInfo[3] = 0x00000603;
        } else {
            CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
        }
    }
    if (Leaf32 == 0x0D && !HasExplicitProfileLeaf && MaxBasicLeaf >= 0x0Du) {
        if (WhpAvx) {
            if (SubLeaf32 == 0) {
                CpuInfo[0] = 0x7;   // XCR0 supported mask: x87 | SSE | AVX (matches WHP XGETBV(0))
                CpuInfo[1] = 0x340; // Enabled XSAVE area size for x87+SSE+AVX (832 bytes)
                CpuInfo[2] = 0x340; // Max XSAVE area size for supported XCR0=0x7
                CpuInfo[3] = 0;
            } else if (SubLeaf32 == 1) {
                CpuInfo[0] &= 0xF;
                CpuInfo[1] = 0x340;
                CpuInfo[2] = 0;
                CpuInfo[3] = 0;
            } else if (SubLeaf32 == 2) {
                CpuInfo[0] = 0x100; // YMM_Hi128 size (256 bytes)
                CpuInfo[1] = 0x240; // YMM_Hi128 offset (576 bytes)
                CpuInfo[2] = 0;
                CpuInfo[3] = 0;
            } else {
                CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
            }
        } else if (SubLeaf32 == 0) {
            CpuInfo[0] = 0x3;   // XCR0 supported mask: x87 | SSE (matches XGETBV(0))
            CpuInfo[1] = 0x240; // Enabled XSAVE area size for x87+SSE
            CpuInfo[2] = 0x240; // Max XSAVE area size for supported XCR0=0x3
            CpuInfo[3] = 0;
        } else if (SubLeaf32 == 1) {
            CpuInfo[0] &= 0xF;
            CpuInfo[1] = 0x240;
            CpuInfo[2] = 0;
            CpuInfo[3] = 0;
        } else {
            CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
        }
    }
    if ((Leaf32 == 0x0Bu && MaxBasicLeaf >= 0x0Bu) ||
        (Leaf32 == 0x1Fu && EffIsIntel && MaxBasicLeaf >= 0x1Fu)) {
        if (!HasExplicitProfileLeaf) {
            uint32_t ThreadsPerCore = (VirtCpuCount >= 2u && (VirtCpuCount % 2u) == 0u) ? 2u : 1u;
            uint32_t SmtShift = (ThreadsPerCore == 2u) ? 1u : 0u;
            uint32_t CoreShift = SmtShift;
            while ((1u << CoreShift) < VirtCpuCount && CoreShift < 16u) {
                ++CoreShift;
            }
            if (SubLeaf32 == 0u) {
                CpuInfo[0] = (int)SmtShift;
                CpuInfo[1] = (int)ThreadsPerCore;
                CpuInfo[2] = (int)((1u << 8) | 0u);
                CpuInfo[3] = (int)CurrentCpuIdx;
            } else if (SubLeaf32 == 1u) {
                CpuInfo[0] = (int)CoreShift;
                CpuInfo[1] = (int)VirtCpuCount;
                CpuInfo[2] = (int)((2u << 8) | 1u);
                CpuInfo[3] = (int)CurrentCpuIdx;
            } else {
                CpuInfo[0] = 0;
                CpuInfo[1] = 0;
                CpuInfo[2] = (int)(SubLeaf32 & 0xFFu);
                CpuInfo[3] = (int)CurrentCpuIdx;
            }
        } else {
            CpuInfo[3] = (int)CurrentCpuIdx;
        }
    }

    if (Leaf32 >= 0x40000000u && Leaf32 <= 0x4FFFFFFFu) {
        if (!HvPresent) {
            CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
        } else {
            std::string HvVen = Prof.HypervisorVendor.empty() ? std::string("Microsoft Hv") : Prof.HypervisorVendor;
            if (!HasExplicitProfileLeaf) {
                CpuInfo[0] = 0; CpuInfo[1] = 0; CpuInfo[2] = 0; CpuInfo[3] = 0;
                if (Leaf32 == 0x40000000u) {
                    char HvBuf[12] = {};
                    size_t CopyLen = HvVen.size() > 12 ? 12 : HvVen.size();
                    memcpy(HvBuf, HvVen.data(), CopyLen);
                    CpuInfo[0] = 0x40000006;
                    memcpy(&CpuInfo[1], HvBuf + 0, 4);
                    memcpy(&CpuInfo[2], HvBuf + 4, 4);
                    memcpy(&CpuInfo[3], HvBuf + 8, 4);
                } else if (Leaf32 == 0x40000001u) {
                    CpuInfo[0] = 0x31237648; // "Hv#1"
                } else if (Leaf32 == 0x40000003u && HvVen == "Microsoft Hv") {
                    CpuInfo[0] = 0x00003FFF;
                    CpuInfo[1] = 0x00000001;
                }
            } else if (Leaf32 == 0x40000000u && !Prof.HypervisorVendor.empty()) {
                char HvBuf[12] = {};
                size_t CopyLen = Prof.HypervisorVendor.size() > 12 ? 12 : Prof.HypervisorVendor.size();
                memcpy(HvBuf, Prof.HypervisorVendor.data(), CopyLen);
                if (CpuInfo[0] < 0x40000000) CpuInfo[0] = 0x40000006;
                memcpy(&CpuInfo[1], HvBuf + 0, 4);
                memcpy(&CpuInfo[2], HvBuf + 4, 4);
                memcpy(&CpuInfo[3], HvBuf + 8, 4);
            }
        }
    }

    if (Leaf32 == 0x80000001u && !HasExplicitProfileLeaf && MaxExtLeaf >= 0x80000001u) {
        // Advertise NX (20), PDPE1GB (26), RDTSCP (27), and LM (29) matching 4-level x64 + 1 GB huge-page support.
        CpuInfo[3] |= (1 << 20) | (1 << 26) | (1 << 27) | (1 << 29);
    }
    if (UseHostCpuid && KevlarBackend::WhpSharedPartition::Instance().IsNestedSvmActive()) {
        if (Leaf32 == 0x80000001u) {
            CpuInfo[2] &= ~(1 << 2); // Hide AMD SVM feature bit even under --host-cpuid.
        } else if (Leaf32 == 0x8000000Au) {
            CpuInfo[0] = 0;
            CpuInfo[1] = 0;
            CpuInfo[2] = 0;
            CpuInfo[3] = 0; // Hide SVM revision & features leaf.
        }
    }
    if (Leaf32 == 0x8000001Eu && EffIsAmd && MaxExtLeaf >= 0x8000001Eu) {
        CpuInfo[0] = (int)CurrentCpuIdx; // ExtendedApicId coherent with pinned virtual CPU
        if (!HasExplicitProfileLeaf) {
            uint32_t ThreadsPerCu = (VirtCpuCount >= 2u && (VirtCpuCount % 2u) == 0u) ? 2u : 1u;
            CpuInfo[1] = (int)(((ThreadsPerCu - 1u) << 8) | ((CurrentCpuIdx / ThreadsPerCu) & 0xFFu));
            CpuInfo[2] = 0;
            CpuInfo[3] = 0;
        }
    }

    if (Prof.Loaded && !Prof.CpuBrand.empty() && (Leaf32 == 0x80000002u || Leaf32 == 0x80000003u || Leaf32 == 0x80000004u)) {
        char BrandBuf[49] = {};
        strncpy_s(BrandBuf, Prof.CpuBrand.c_str(), 48);
        size_t Off = (Leaf32 == 0x80000002u) ? 0 : (Leaf32 == 0x80000003u ? 16 : 32);
        memcpy(CpuInfo, BrandBuf + Off, 16);
    }

    {
        KevlarTelemetry::RecordCpuid((uint32_t)Rax, (uint32_t)Rcx, DriverRva,
            (uint32_t)CpuInfo[0], (uint32_t)CpuInfo[1], (uint32_t)CpuInfo[2], (uint32_t)CpuInfo[3]);
    }

    if (DiagnosticHooksEnabled) {
        if (Rax == 0x80000002 || Rax == 0x80000003 || Rax == 0x80000004) {
            char BrandChunk[17] = {};
            memcpy(BrandChunk, CpuInfo, 16);
            BrandChunk[16] = 0;
            Logger::Log("{RED}  [CPUID Brand] chunk: \"%s\"{RESET}\n", BrandChunk);
        }

        if (Rax == 0x15) {
            Logger::Log("{RED}  [CPUID 0x15] TSC/Crystal: denom=%u numer=%u crystal_hz=%u{RESET}\n",
                CpuInfo[0], CpuInfo[1], CpuInfo[2]);
        }

        if (Rax == 0x16) {
            Logger::Log("{RED}  [CPUID 0x16] Freq: base=%uMHz max=%uMHz bus=%uMHz{RESET}\n",
                CpuInfo[0] & 0xFFFF, CpuInfo[1] & 0xFFFF, CpuInfo[2] & 0xFFFF);
        }

        if (Rax == 0x80000007) {
            bool InvariantTsc = (CpuInfo[3] >> 8) & 1;
            Logger::Log("{RED}  [CPUID 80000007] InvariantTSC bit (EDX.8): %d{RESET}\n", InvariantTsc);
        }

        Logger::Log("{RED}  [POST-SPOOF] EAX=0x%08x EBX=0x%08x ECX=0x%08x EDX=0x%08x{RESET}\n",
            CpuInfo[0], CpuInfo[1], CpuInfo[2], CpuInfo[3]);
    }

    uint64_t OutEax = (uint32_t)CpuInfo[0];
    uint64_t OutEbx = (uint32_t)CpuInfo[1];
    uint64_t OutEcx = (uint32_t)CpuInfo[2];
    uint64_t OutEdx = (uint32_t)CpuInfo[3];

    uc_reg_write(Uc, UC_X86_REG_RAX, &OutEax);
    uc_reg_write(Uc, UC_X86_REG_RBX, &OutEbx);
    uc_reg_write(Uc, UC_X86_REG_RCX, &OutEcx);
    uc_reg_write(Uc, UC_X86_REG_RDX, &OutEdx);

    if (DIAG_IS_ENABLED()) {
        CpuidEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        Ev.Base.Rip = Rip;
        DiagCenter::Instance().ResolveVaToModule(Rip, Ev.Base.ModuleBase, Ev.Base.ModuleRva, Ev.ModuleName, sizeof(Ev.ModuleName));
        Ev.Leaf = (uint32_t)Rax;
        Ev.SubLeaf = (uint32_t)Rcx;
        int OrigCpuInfo[4] = { PreCpuidInfo[0], PreCpuidInfo[1], PreCpuidInfo[2], PreCpuidInfo[3] };
        if (UseHostCpuid) {
            __cpuidex(OrigCpuInfo, (int)Rax, (int)Rcx);
        }
        Ev.PreEax = (uint32_t)OrigCpuInfo[0];
        Ev.PreEbx = (uint32_t)OrigCpuInfo[1];
        Ev.PreEcx = (uint32_t)OrigCpuInfo[2];
        Ev.PreEdx = (uint32_t)OrigCpuInfo[3];
        Ev.PostEax = (uint32_t)CpuInfo[0];
        Ev.PostEbx = (uint32_t)CpuInfo[1];
        Ev.PostEcx = (uint32_t)CpuInfo[2];
        Ev.PostEdx = (uint32_t)CpuInfo[3];
        Ev.ChangedBits[0] = (Ev.PreEax != Ev.PostEax) ? 1 : 0;
        Ev.ChangedBits[1] = (Ev.PreEbx != Ev.PostEbx) ? 1 : 0;
        Ev.ChangedBits[2] = (Ev.PreEcx != Ev.PostEcx) ? 1 : 0;
        Ev.ChangedBits[3] = (Ev.PreEdx != Ev.PostEdx) ? 1 : 0;
        Ev.HypervisorPresent = ((uint32_t)Rax == 1) ? ((CpuInfo[2] >> 31) & 1) : 0;
        Ev.SelfModify = 0;
        char VendorStr[13] = {};
        memcpy(VendorStr + 0, &CpuInfo[1], 4);
        memcpy(VendorStr + 4, &CpuInfo[3], 4);
        memcpy(VendorStr + 8, &CpuInfo[2], 4);
        VendorStr[12] = 0;
        memcpy(Ev.VendorStr, VendorStr, 13);
        const char* LeafName = "Unknown";
        if ((uint32_t)Rax == 0) LeafName = "MaxStdLeaf+Vendor";
        else if ((uint32_t)Rax == 1) LeafName = "FeatureBits";
        else if ((uint32_t)Rax == 7) LeafName = "ExtendedFeatures";
        else if ((uint32_t)Rax == 0x0B) LeafName = "Topology";
        else if ((uint32_t)Rax == 0x0D) LeafName = "XSave";
        else if ((uint32_t)Rax == 0x15) LeafName = "TSCCoreFreq";
        else if ((uint32_t)Rax >= 0x40000000 && (uint32_t)Rax <= 0x40000006) LeafName = "HV_Leaf";
        else if ((uint32_t)Rax == 0x80000000) LeafName = "MaxExtLeaf";
        else if ((uint32_t)Rax == 0x80000001) LeafName = "ExtFeatures";
        strncpy(Ev.LeafName, LeafName, sizeof(Ev.LeafName) - 1);
        DIAG_CPUID(Ev);
    }

    TlsCpuidBetweenRdtsc = true;
}
