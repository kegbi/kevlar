#include "host/config/kevlar_snapshot.h"
#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/timing_spoof.h"
#include "core/loader/kernel_structs.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/process/unicorn_threading.h"
#include "core/registry/virtual_fs.h"
#include "core/debug/dbg_bugcheck.h"
#include "core/debug/dbg_print.h"
#include "api/io/io_device.h"
#include "api/io/flt_filter.h"
#include "api/net/net_wfp_wsk.h"
#include "api/ke/ke_apc.h"
#include "api/ke/ke_misc.h"
#include "api/ke/ke_timer.h"
#include "api/ex/ex_misc.h"
#include "api/mm/mm_virtual.h"
#include "api/nt/nt_memory.h"
#include "api/ob/cm_callback.h"
#include "api/ob/ob_object.h"
#include "api/ps/ps_notify.h"
#include "include/ntoskrnl_struct.h"
#include <Logger/Logger.h>
#include <cctype>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <malloc.h>
#include <sstream>
#include <vector>

namespace KevlarSnapshot {

namespace fs = std::filesystem;

namespace {

#pragma pack(push, 1)
struct SnapshotHeader {
    uint32_t Magic;
    uint32_t Version;
    uint64_t NextPoolAddr;
    uint64_t NextUsermodeAddr;
    uint64_t Regs[19];
    uint64_t MajorFunctions[28];
    uint32_t DeviceCount;
};
struct SnapshotExtV2 {
    uint64_t GsBase;
    uint64_t FsBase;
    uint64_t Xmm[16][2];
};
struct SnapshotExtV3 {
    uint32_t ExtMagic;
    uint32_t MxCsr;
    uint64_t DriverUnload;
    uint32_t DriverEntryStatus;
    uint8_t  DriverEntryCompleted;
    uint8_t  EngineIrql;
    uint16_t Reserved0;
    uint64_t Dr[8];
    int64_t  VirtualSleepBias100Ns;
    uint64_t LastIssuedTsc;
    uint32_t GlobalMsrCount;
    uint32_t EngineMsrCount;
    uint32_t MsrBiasCount;
};
struct SnapshotMsrPair {
    uint32_t MsrId;
    uint64_t Value;
};
struct SnapshotMsrBiasPair {
    uint32_t MsrId;
    int64_t  Bias;
};
#pragma pack(pop)

void CopyTreeSafe(const fs::path& Src, const fs::path& Dst) {
    std::error_code Ec;
    if (!fs::exists(Src, Ec)) return;
    fs::create_directories(Dst, Ec);
    fs::copy(Src, Dst, fs::copy_options::recursive | fs::copy_options::overwrite_existing, Ec);
}

bool SafeReadUcChunk(uc_engine* Uc, uint64_t Va, void* Dst, size_t Len) {
    __try {
        return uc_mem_read(Uc, Va, Dst, Len) == UC_ERR_OK;
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return false;
    }
}

} // namespace

bool SaveSnapshot(uc_engine* Uc, const std::string& DirPath, bool AllowRemap) {
    if (!Uc || DirPath.empty()) return false;
    std::error_code Ec;
    fs::path Root(DirPath);
    fs::create_directories(Root, Ec);

    SnapshotHeader Hdr = {};
    Hdr.Magic = 0x4E53564B;
    Hdr.Version = 4;
    Hdr.NextPoolAddr = UnicornMem::NextPoolAddr;
    Hdr.NextUsermodeAddr = UnicornMem::NextUsermodeAddr;

    const int RegIds[19] = {
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_RFLAGS, UC_X86_REG_CR3
    };
    for (int I = 0; I < 19; I++) uc_reg_read(Uc, RegIds[I], &Hdr.Regs[I]);

    uint64_t SavedDriverUnload = 0;
    auto DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC);
    if (DrvObjHost) {
        for (int I = 0; I < 28; I++) Hdr.MajorFunctions[I] = (uint64_t)DrvObjHost->MajorFunction[I];
        SavedDriverUnload = (uint64_t)DrvObjHost->DriverUnload;
    } else {
        uc_mem_read(Uc, DRIVER_OBJ_BASE_UC + offsetof(_DRIVER_OBJECT, MajorFunction), Hdr.MajorFunctions, sizeof(Hdr.MajorFunctions));
        uc_mem_read(Uc, DRIVER_OBJ_BASE_UC + offsetof(_DRIVER_OBJECT, DriverUnload), &SavedDriverUnload, sizeof(SavedDriverUnload));
    }
    if (!SavedDriverUnload) {
        SavedDriverUnload = (uint64_t)drvObj.DriverUnload;
    }

    std::vector<DeviceTracker::DeviceInfo> DevsCopy;
    {
        std::lock_guard<std::mutex> G(DeviceTracker::DeviceLock);
        DevsCopy = DeviceTracker::Devices;
    }
    Hdr.DeviceCount = (uint32_t)DevsCopy.size();

    SnapshotExtV2 ExtV2 = {};
    uc_reg_read(Uc, UC_X86_REG_GS_BASE, &ExtV2.GsBase);
    uc_reg_read(Uc, UC_X86_REG_FS_BASE, &ExtV2.FsBase);
    for (int I = 0; I < 16; I++) uc_reg_read(Uc, UC_X86_REG_XMM0 + I, ExtV2.Xmm[I]);

    SnapshotExtV3 ExtV3 = {};
    ExtV3.ExtMagic = 0x3356534Bu;
    ExtV3.MxCsr = 0x1F80u;
    uc_reg_read(Uc, UC_X86_REG_MXCSR, &ExtV3.MxCsr);
    ExtV3.DriverUnload = SavedDriverUnload;
    bool EntryCompleted = false;
    uint64_t EntryStatus = 0;
    KevlarTelemetry::GetDriverEntryResult(EntryCompleted, EntryStatus);
    ExtV3.DriverEntryStatus = (uint32_t)EntryStatus;
    ExtV3.DriverEntryCompleted = EntryCompleted ? 1u : 0u;
    ExtV3.EngineIrql = UnicornEmu::GetEngineIrql(Uc);
    const int DrIds[8] = {
        UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
        UC_X86_REG_DR4, UC_X86_REG_DR5, UC_X86_REG_DR6, UC_X86_REG_DR7
    };
    for (int I = 0; I < 8; I++) uc_reg_read(Uc, DrIds[I], &ExtV3.Dr[I]);
    ExtV3.VirtualSleepBias100Ns = GetVirtualSleepBias100Ns();
    ExtV3.LastIssuedTsc = GetLastIssuedVirtualTsc();

    std::vector<std::pair<uint32_t, uint64_t>> GlobalMsrs;
    std::vector<std::pair<uint32_t, uint64_t>> EngineMsrs;
    std::vector<std::pair<uint32_t, int64_t>> MsrBiases;
    UnicornEmu::ExportMsrSnapshot(Uc, GlobalMsrs, EngineMsrs, MsrBiases);
    ExtV3.GlobalMsrCount = (uint32_t)GlobalMsrs.size();
    ExtV3.EngineMsrCount = (uint32_t)EngineMsrs.size();
    ExtV3.MsrBiasCount = (uint32_t)MsrBiases.size();

    detail::SnapshotExtV4 ExtV4 = {};
    ExtV4.ExtMagic = detail::kSnapshotExtV4Magic;
    const std::string DrvPath = KevlarTelemetry::GetDriverPathSnapshot();
    if (!DrvPath.empty()) {
        if (!detail::ComputeDriverFileSha256(DrvPath, ExtV4.DriverFileSize, ExtV4.DriverSha256)) {
            Logger::Log("{RED}[SNAPSHOT] Failed to hash driver file: %s{RESET}\n", DrvPath.c_str());
            return false;
        }
    }
    detail::CaptureV4SysRegs(Uc, ExtV4);
    if (!detail::SaveSnapshotV4Sidecars(Root, ExtV4.PoolMetaCount, ExtV4.HandleMetaCount, ExtV4.ObjDirMetaCount)) {
        Logger::Log("{RED}[SNAPSHOT] Failed to save v4 sidecar metadata{RESET}\n");
        return false;
    }

    {
        std::ofstream RegFile(Root / "regs.bin", std::ios::binary | std::ios::trunc);
        if (!RegFile.is_open()) return false;
        RegFile.write((const char*)&Hdr, sizeof(Hdr));
        RegFile.write((const char*)&ExtV2, sizeof(ExtV2));
        for (const auto& D : DevsCopy) {
            std::string U8Name = KevlarTelemetry::WideToUtf8(D.DeviceName);
            if (!D.SymLinkName.empty()) {
                U8Name.push_back('\t');
                U8Name += KevlarTelemetry::WideToUtf8(D.SymLinkName);
            }
            uint32_t NameLen = (uint32_t)U8Name.size();
            RegFile.write((const char*)&D.UcAddr, sizeof(D.UcAddr));
            RegFile.write((const char*)&D.DeviceType, sizeof(D.DeviceType));
            RegFile.write((const char*)&NameLen, sizeof(NameLen));
            if (NameLen > 0) RegFile.write(U8Name.data(), NameLen);
        }
        RegFile.write((const char*)&ExtV3, sizeof(ExtV3));
        for (const auto& [Id, Val] : GlobalMsrs) {
            SnapshotMsrPair P{ Id, Val };
            RegFile.write((const char*)&P, sizeof(P));
        }
        for (const auto& [Id, Val] : EngineMsrs) {
            SnapshotMsrPair P{ Id, Val };
            RegFile.write((const char*)&P, sizeof(P));
        }
        for (const auto& [Id, Bias] : MsrBiases) {
            SnapshotMsrBiasPair P{ Id, Bias };
            RegFile.write((const char*)&P, sizeof(P));
        }
        RegFile.write((const char*)&ExtV4, sizeof(ExtV4));
        if (!RegFile.good()) return false;
    }

    constexpr uint64_t kSnapshotChunkSize = 64ULL * 1024ULL * 1024ULL;
    constexpr uint64_t kMaxSnapshotRegionSize = 512ULL * 1024ULL * 1024ULL;

    if (AllowRemap) {
        std::shared_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
        std::lock_guard<std::mutex> MGuard(UnicornEmu::UcMapLock);
        for (const auto& KV : UnicornMem::Allocations) {
            uint64_t Base = KV.first;
            void* HostPtr = KV.second.HostPtr;
            uint64_t Sz = KV.second.Size;
            if (HostPtr && Sz > 0 && Sz <= kMaxSnapshotRegionSize) {
                uint8_t Probe = 0;
                if (uc_mem_read(Uc, Base, &Probe, 1) != UC_ERR_OK) uc_mem_map_ptr(Uc, Base, Sz, UC_PROT_ALL, HostPtr);
            }
        }
    }

    uc_mem_region* Regions = nullptr;
    uint32_t Count = 0;
    if (uc_mem_regions(Uc, &Regions, &Count) == UC_ERR_OK && Regions) {
        std::ofstream RegIndex(Root / "regions.tsv", std::ios::binary | std::ios::trunc);
        uint32_t SavedCount = 0;
        std::vector<std::pair<uint64_t, uint64_t>> SavedRanges;
        SavedRanges.reserve(Count);
        std::sort(SavedRanges.begin(), SavedRanges.end());
        auto IsRangeCovered = [&SavedRanges](uint64_t SBegin, uint64_t SSize) -> bool {
            const uint64_t SEnd = SBegin + SSize;
            auto It = std::upper_bound(SavedRanges.begin(), SavedRanges.end(), std::make_pair(SBegin, UINT64_MAX));
            if (It != SavedRanges.begin()) {
                --It;
                if (SBegin >= It->first && SEnd <= It->second) return true;
            }
            return false;
        };
        for (uint32_t I = 0; I < Count; I++) {
            uint64_t Begin = Regions[I].begin;
            uint64_t Size = Regions[I].end - Regions[I].begin + 1;
            if (Size == 0 || Size > kMaxSnapshotRegionSize || GuestPageTables::IsSelfRefVa(Begin) || GuestPageTables::IsPfnDatabaseVa(Begin)) continue;
            for (uint64_t SliceOff = 0; SliceOff < Size; SliceOff += kSnapshotChunkSize) {
                const uint64_t SliceBegin = Begin + SliceOff;
                const uint64_t SliceSize = (Size - SliceOff > kSnapshotChunkSize) ? kSnapshotChunkSize : (Size - SliceOff);
                std::vector<uint8_t> Buf((size_t)SliceSize, 0);
                bool AnyPageOk = false;
                if (SafeReadUcChunk(Uc, SliceBegin, Buf.data(), (size_t)SliceSize)) {
                    AnyPageOk = true;
                } else {
                    for (uint64_t Off = 0; Off < SliceSize; ) {
                        size_t Chunk = (size_t)((SliceSize - Off > 0x1000ULL) ? 0x1000ULL : (SliceSize - Off));
                        uint64_t PageVa = SliceBegin + Off;
                        if (PageVa >= 0xFFFFB00000000000ULL && PageVa < UnicornMem::NextPoolAddr &&
                            !UnicornMem::UcToHost(PageVa) && !ProcessVmManager::ResolveProcessOrAliasVaToHostPtr(PageVa)) {
                            Off += Chunk;
                            continue;
                        }
                        if (SafeReadUcChunk(Uc, PageVa, Buf.data() + Off, Chunk)) AnyPageOk = true;
                        Off += Chunk;
                    }
                }
                if (!AnyPageOk) continue;
                char NameBuf[64] = {};
                sprintf_s(NameBuf, "mem_%u.bin", SavedCount);
                std::ofstream MemOut(Root / NameBuf, std::ios::binary | std::ios::trunc);
                if (!MemOut.is_open()) continue;
                MemOut.write((const char*)Buf.data(), (std::streamsize)SliceSize);
                char LineBuf[160] = {};
                sprintf_s(LineBuf, "0x%llx\t0x%llx\t%u\t%s\n", (unsigned long long)SliceBegin, (unsigned long long)SliceSize, Regions[I].perms, NameBuf);
                RegIndex << LineBuf;
                SavedRanges.emplace_back(SliceBegin, SliceBegin + SliceSize);
                SavedCount++;
            }
        }
        uc_free(Regions);

        if (!AllowRemap) {
            std::shared_lock<std::shared_mutex> PGuard(UnicornMem::PoolLock);
            std::lock_guard<std::mutex> MGuard(UnicornEmu::UcMapLock);
            for (const auto& KV : UnicornMem::Allocations) {
                uint64_t Base = KV.first;
                uint8_t* HostPtr = static_cast<uint8_t*>(KV.second.HostPtr);
                uint64_t Sz = KV.second.Size;
                if (!HostPtr || Sz == 0 || Sz > kMaxSnapshotRegionSize) continue;
                for (uint64_t SliceOff = 0; SliceOff < Sz; SliceOff += kSnapshotChunkSize) {
                    const uint64_t SliceBegin = Base + SliceOff;
                    const uint64_t SliceSize = (Sz - SliceOff > kSnapshotChunkSize) ? kSnapshotChunkSize : (Sz - SliceOff);
                    if (IsRangeCovered(SliceBegin, SliceSize)) continue;
                    char NameBuf[64] = {};
                    sprintf_s(NameBuf, "mem_%u.bin", SavedCount);
                    std::ofstream MemOut(Root / NameBuf, std::ios::binary | std::ios::trunc);
                    if (!MemOut.is_open()) continue;
                    MemOut.write((const char*)(HostPtr + SliceOff), (std::streamsize)SliceSize);
                    uint32_t SavedPerms = UnicornMem::GetPageProtection(SliceBegin, UC_PROT_ALL);
                    char LineBuf[160] = {};
                    sprintf_s(LineBuf, "0x%llx\t0x%llx\t%u\t%s\n", (unsigned long long)SliceBegin, (unsigned long long)SliceSize, SavedPerms, NameBuf);
                    RegIndex << LineBuf;
                    SavedRanges.emplace_back(SliceBegin, SliceBegin + SliceSize);
                    SavedCount++;
                }
            }
        }
        std::sort(SavedRanges.begin(), SavedRanges.end());
        Logger::Log("{GRN}[SNAPSHOT] Saved %u regions and %u devices to %s{RESET}\n", SavedCount, Hdr.DeviceCount, DirPath.c_str());
    }

    {
        std::vector<std::pair<uint64_t, uint64_t>> PhysPairs;
        uint64_t NextPhys = 0, NextLowPhys = 0;
        ProcessVmManager::ExportPhysicalMappings(PhysPairs, NextPhys, NextLowPhys);
        std::ofstream PhysOut(Root / "phys_map.tsv", std::ios::binary | std::ios::trunc);
        if (PhysOut.is_open()) {
            char HdrLine[128] = {};
            sprintf_s(HdrLine, "#cursors\t0x%llx\t0x%llx\n", (unsigned long long)NextPhys, (unsigned long long)NextLowPhys);
            PhysOut << HdrLine;
            for (const auto& [GuestVa, PhysPage] : PhysPairs) {
                char RowLine[128] = {};
                sprintf_s(RowLine, "0x%llx\t0x%llx\n", (unsigned long long)GuestVa, (unsigned long long)PhysPage);
                PhysOut << RowLine;
            }
        }
    }
    {
        std::ofstream CbOut(Root / "callbacks.tsv", std::ios::binary | std::ios::trunc);
        if (CbOut.is_open()) {
            PsNotifyManager::ExportSnapshot(CbOut);
            ExportDebugPrintCallbacksSnapshot(CbOut);
            ExportBugCheckSnapshot(CbOut);
            ObCallbackManager::ExportSnapshot(CbOut);
            CmCallbackManager::ExportSnapshot(CbOut);
            SeImageVerifyManager::ExportSnapshot(CbOut);
            FltExportSnapshot(CbOut);
            NetWfpWsk::ExportSnapshot(CbOut);
            ExCallbackExportSnapshot(CbOut);
            IoExportShutdownSnapshot(CbOut);
            IoExportPnpSnapshot(CbOut);
            KeExportBoundCallbacksSnapshot(CbOut);
            KeExportNmiCallbacksSnapshot(CbOut);
            KeExportProcessorChangeSnapshot(CbOut);
            UnicornThread::ExportSnapshot(CbOut);
            ExExportTimerSnapshot(CbOut);
            KeExportTimerSnapshot(CbOut);
            VirtualFs::ExportVfsHandleSnapshot(CbOut);
            {
                char ClockLine[128] = {};
                snprintf(ClockLine, sizeof(ClockLine), "sys_time_offset\t%lld\ntimer_res\t%u\n",
                    (long long)GetVirtualSystemTimeOffset100Ns(),
                    (unsigned)GetVirtualTimerResolution100Ns());
                CbOut << ClockLine;
            }
        }
    }
    CopyTreeSafe(VirtualFs::GetVfsRoot(), Root / "vfs");
    CopyTreeSafe(VirtualFs::GetVregRoot(), Root / "vreg");
    return true;
}

bool LoadSnapshot(uc_engine* Uc, const std::string& DirPath, uint64_t* OutRestoredRip) {
    if (!Uc || DirPath.empty()) return false;
    fs::path Root(DirPath);
    std::ifstream RegFile(Root / "regs.bin", std::ios::binary);
    if (!RegFile.is_open()) {
        Logger::Log("{RED}[SNAPSHOT] Missing regs.bin in %s{RESET}\n", DirPath.c_str());
        return false;
    }

    SnapshotHeader Hdr = {};
    RegFile.read((char*)&Hdr, sizeof(Hdr));
    if (!RegFile || Hdr.Magic != 0x4E53564B || (Hdr.Version < 1 || Hdr.Version > 4)) {
        Logger::Log("{RED}[SNAPSHOT] Invalid snapshot header in %s{RESET}\n", DirPath.c_str());
        return false;
    }

    SnapshotExtV2 ExtV2 = {};
    bool HasExtV2 = false;
    if (Hdr.Version >= 2) {
        RegFile.read((char*)&ExtV2, sizeof(ExtV2));
        if (!RegFile) {
            Logger::Log("{RED}[SNAPSHOT] Truncated v2 snapshot header in %s{RESET}\n", DirPath.c_str());
            return false;
        }
        HasExtV2 = true;
    }

    // Parse and validate device records + ExtV3 + ExtV4 BEFORE mutating live emulator state.
    if (Hdr.DeviceCount > 4096u) {
        Logger::Log("{RED}[SNAPSHOT] Excessive device count (%u) in %s{RESET}\n", Hdr.DeviceCount, DirPath.c_str());
        return false;
    }
    std::vector<DeviceTracker::DeviceInfo> ParsedDevs;
    ParsedDevs.reserve(Hdr.DeviceCount);
    for (uint32_t I = 0; I < Hdr.DeviceCount; I++) {
        uint64_t UcAddr = 0;
        uint32_t DevType = 0, NameLen = 0;
        RegFile.read((char*)&UcAddr, sizeof(UcAddr));
        RegFile.read((char*)&DevType, sizeof(DevType));
        RegFile.read((char*)&NameLen, sizeof(NameLen));
        if (!RegFile || NameLen >= 4096u) {
            Logger::Log("{RED}[SNAPSHOT] Invalid or truncated device record %u in %s{RESET}\n", I, DirPath.c_str());
            return false;
        }
        std::string U8Name;
        if (NameLen > 0) {
            U8Name.resize(NameLen);
            RegFile.read(&U8Name[0], NameLen);
            if (!RegFile) {
                Logger::Log("{RED}[SNAPSHOT] Truncated device name %u in %s{RESET}\n", I, DirPath.c_str());
                return false;
            }
        }
        std::wstring WName, WSym;
        if (!U8Name.empty()) {
            size_t TabPos = U8Name.find('\t');
            std::string DevPart = (TabPos == std::string::npos) ? U8Name : U8Name.substr(0, TabPos);
            std::string SymPart = (TabPos == std::string::npos) ? std::string() : U8Name.substr(TabPos + 1);
            if (!DevPart.empty()) {
                int WLen = MultiByteToWideChar(CP_UTF8, 0, DevPart.c_str(), (int)DevPart.size(), nullptr, 0);
                if (WLen > 0) { WName.resize(WLen); MultiByteToWideChar(CP_UTF8, 0, DevPart.c_str(), (int)DevPart.size(), &WName[0], WLen); }
            }
            if (!SymPart.empty()) {
                int SLen = MultiByteToWideChar(CP_UTF8, 0, SymPart.c_str(), (int)SymPart.size(), nullptr, 0);
                if (SLen > 0) { WSym.resize(SLen); MultiByteToWideChar(CP_UTF8, 0, SymPart.c_str(), (int)SymPart.size(), &WSym[0], SLen); }
            }
        }
        ParsedDevs.push_back({ UcAddr, WName, WSym, DevType });
    }

    SnapshotExtV3 ExtV3 = {};
    bool HasExtV3 = false;
    std::vector<std::pair<uint32_t, uint64_t>> GlobalMsrs;
    std::vector<std::pair<uint32_t, uint64_t>> EngineMsrs;
    std::vector<std::pair<uint32_t, int64_t>> MsrBiases;
    if (Hdr.Version >= 3) {
        RegFile.read((char*)&ExtV3, sizeof(ExtV3));
        if (!RegFile || ExtV3.ExtMagic != 0x3356534Bu ||
            ExtV3.GlobalMsrCount > 4096u || ExtV3.EngineMsrCount > 4096u || ExtV3.MsrBiasCount > 4096u) {
            Logger::Log("{RED}[SNAPSHOT] Invalid or corrupt ExtV3 header in %s{RESET}\n", DirPath.c_str());
            return false;
        }
        HasExtV3 = true;
        for (uint32_t I = 0; I < ExtV3.GlobalMsrCount; ++I) {
            SnapshotMsrPair P{};
            RegFile.read((char*)&P, sizeof(P));
            if (!RegFile) return false;
            GlobalMsrs.emplace_back(P.MsrId, P.Value);
        }
        for (uint32_t I = 0; I < ExtV3.EngineMsrCount; ++I) {
            SnapshotMsrPair P{};
            RegFile.read((char*)&P, sizeof(P));
            if (!RegFile) return false;
            EngineMsrs.emplace_back(P.MsrId, P.Value);
        }
        for (uint32_t I = 0; I < ExtV3.MsrBiasCount; ++I) {
            SnapshotMsrBiasPair P{};
            RegFile.read((char*)&P, sizeof(P));
            if (!RegFile) return false;
            MsrBiases.emplace_back(P.MsrId, P.Bias);
        }
    }

    detail::SnapshotExtV4 ExtV4 = {};
    bool HasExtV4 = false;
    if (Hdr.Version >= 4) {
        RegFile.read((char*)&ExtV4, sizeof(ExtV4));
        if (!RegFile || ExtV4.ExtMagic != detail::kSnapshotExtV4Magic) {
            Logger::Log("{RED}[SNAPSHOT] Invalid or truncated ExtV4 header in %s{RESET}\n", DirPath.c_str());
            return false;
        }
        HasExtV4 = true;
        const std::string CurDrvPath = KevlarTelemetry::GetDriverPathSnapshot();
        if (ExtV4.DriverFileSize != 0 && !CurDrvPath.empty()) {
            uint64_t CurSize = 0;
            uint8_t CurSha[32] = {};
            if (!detail::ComputeDriverFileSha256(CurDrvPath, CurSize, CurSha)) {
                Logger::Log("{RED}[SNAPSHOT] Cannot hash current driver for snapshot validation: %s{RESET}\n", CurDrvPath.c_str());
                return false;
            }
            if (CurSize != ExtV4.DriverFileSize || memcmp(CurSha, ExtV4.DriverSha256, 32) != 0) {
                Logger::Log("{RED}[SNAPSHOT] Driver size/SHA-256 mismatch (expected %llu B, got %llu B){RESET}\n",
                    (unsigned long long)ExtV4.DriverFileSize, (unsigned long long)CurSize);
                return false;
            }
        }
    }

    // Parse & validate regions.tsv entries strictly before restoring memory.
    std::ifstream RegIndex(Root / "regions.tsv", std::ios::binary);
    if (!RegIndex.is_open()) {
        Logger::Log("{RED}[SNAPSHOT] Missing regions.tsv in %s{RESET}\n", DirPath.c_str());
        return false;
    }
    std::vector<detail::SnapshotRegionEntry> RegionEntries;
    std::string Line;
    while (std::getline(RegIndex, Line)) {
        if (!Line.empty() && Line.back() == '\r') Line.pop_back();
        if (Line.empty()) continue;
        std::istringstream Iss(Line);
        std::string BeginStr, SizeStr, PermsStr, FileName;
        if (!(Iss >> BeginStr >> SizeStr >> PermsStr >> FileName)) {
            Logger::Log("{RED}[SNAPSHOT] Malformed regions.tsv line in %s{RESET}\n", DirPath.c_str());
            return false;
        }
        if (!detail::IsSafeSnapshotLeafFilename(Root, FileName)) {
            Logger::Log("{RED}[SNAPSHOT] Unsafe region filename rejected: '%s'{RESET}\n", FileName.c_str());
            return false;
        }
        uint64_t Begin = _strtoui64(BeginStr.c_str(), nullptr, 16);
        uint64_t Size = _strtoui64(SizeStr.c_str(), nullptr, 16);
        uint32_t Perms = (uint32_t)strtoul(PermsStr.c_str(), nullptr, 10);
        if (Size == 0 || Size > (64ULL * 1024ULL * 1024ULL) || GuestPageTables::IsSelfRefVa(Begin) || GuestPageTables::IsPfnDatabaseVa(Begin)) continue;
        std::error_code SizeEc;
        uintmax_t ActualSz = fs::file_size(Root / FileName, SizeEc);
        if (SizeEc || ActualSz < Size) {
            Logger::Log("{RED}[SNAPSHOT] Missing or truncated region file '%s' (need %llu B){RESET}\n",
                FileName.c_str(), (unsigned long long)Size);
            return false;
        }
        RegionEntries.push_back({ Begin, Size, Perms, FileName });
    }

    UnicornMem::NextPoolAddr = Hdr.NextPoolAddr;
    UnicornMem::NextUsermodeAddr = Hdr.NextUsermodeAddr;
    UnicornMem::ResetPoolArena();

    uint32_t Restored = 0;
    if (!detail::RestoreSnapshotRegionsCoalesced(Uc, Root, RegionEntries, Restored)) {
        return false;
    }
    {
        std::lock_guard<std::mutex> ThrGuard(UnicornThread::ThreadLock);
        for (const auto& RE : RegionEntries) {
            const uint64_t EndAligned = PAGE_ALIGN_UP(RE.Begin + RE.Size);
            if (RE.Begin >= 0xFFFFF71000000000ULL && RE.Begin < 0xFFFFF72000000000ULL) {
                const uint64_t NextStack = EndAligned + 0x1000ULL;
                if (NextStack > UnicornThread::NextStackAddr) UnicornThread::NextStackAddr = NextStack;
            }
            if (RE.Begin >= 0xFFFFF80600000000ULL && RE.Begin < 0xFFFFF80700000000ULL) {
                if (EndAligned > UnicornThread::NextEthreadAddr) UnicornThread::NextEthreadAddr = EndAligned;
            }
            if (RE.Begin >= POOL_BASE_UC && RE.Begin < POOL_BASE_UC + 0x100000000ULL) {
                if (EndAligned > UnicornMem::NextPoolAddr) UnicornMem::NextPoolAddr = EndAligned;
            }
        }
    }

    {
        std::ifstream PhysIn(Root / "phys_map.tsv", std::ios::binary);
        if (PhysIn.is_open()) {
            std::vector<std::pair<uint64_t, uint64_t>> PhysPairs;
            uint64_t NextPhys = 0, NextLowPhys = 0;
            std::string PLine;
            while (std::getline(PhysIn, PLine)) {
                if (PLine.empty()) continue;
                std::istringstream PIss(PLine);
                std::string C0, C1, C2;
                if (!(PIss >> C0 >> C1)) continue;
                if (C0 == "#cursors" && (PIss >> C2)) {
                    NextPhys = _strtoui64(C1.c_str(), nullptr, 16);
                    NextLowPhys = _strtoui64(C2.c_str(), nullptr, 16);
                } else if (C0[0] != '#') {
                    PhysPairs.emplace_back(_strtoui64(C0.c_str(), nullptr, 16), _strtoui64(C1.c_str(), nullptr, 16));
                }
            }
            ProcessVmManager::ImportPhysicalMappings(PhysPairs, NextPhys, NextLowPhys);
        }
        GuestPageTables::InvalidateEngineSelfRefMappings(Uc, true);
        GuestPageTables::ResetAll();
        GuestPageTables::EnsureHierarchyForProcess(0x1AD002ULL, EPROCESS_BASE_UC);
    }

    auto DrvObjHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC);
    if (DrvObjHost) {
        for (int I = 0; I < 28; I++) DrvObjHost->MajorFunction[I] = (decltype(DrvObjHost->MajorFunction[I]))Hdr.MajorFunctions[I];
        drvObj.DriverUnload = DrvObjHost->DriverUnload;
    }

    {
        std::lock_guard<std::mutex> G(DeviceTracker::DeviceLock);
        DeviceTracker::Devices = std::move(ParsedDevs);
    }

    const int RegIds[19] = {
        UC_X86_REG_RAX, UC_X86_REG_RBX, UC_X86_REG_RCX, UC_X86_REG_RDX,
        UC_X86_REG_RSI, UC_X86_REG_RDI, UC_X86_REG_RBP, UC_X86_REG_RSP,
        UC_X86_REG_R8,  UC_X86_REG_R9,  UC_X86_REG_R10, UC_X86_REG_R11,
        UC_X86_REG_R12, UC_X86_REG_R13, UC_X86_REG_R14, UC_X86_REG_R15,
        UC_X86_REG_RIP, UC_X86_REG_RFLAGS, UC_X86_REG_CR3
    };
    for (int I = 0; I < 19; I++) {
        if (RegIds[I] != UC_X86_REG_CR3) uc_reg_write(Uc, RegIds[I], &Hdr.Regs[I]);
    }
    {
        const uint64_t RestoredCr3 = Hdr.Regs[18] ? Hdr.Regs[18] : 0x1AD002ULL;
        uc_reg_write(Uc, UC_X86_REG_CR3, &RestoredCr3);
        if ((RestoredCr3 & ~0xFFFULL) != 0x1AD000ULL) {
            GuestPageTables::EnsureHierarchyForProcess(RestoredCr3, ProcessVmManager::GetCurrentProcessSpaceUc());
        }
    }
    if (HasExtV2) {
        if (ExtV2.GsBase) uc_reg_write(Uc, UC_X86_REG_GS_BASE, &ExtV2.GsBase);
        if (ExtV2.FsBase) uc_reg_write(Uc, UC_X86_REG_FS_BASE, &ExtV2.FsBase);
        for (int I = 0; I < 16; I++) uc_reg_write(Uc, UC_X86_REG_XMM0 + I, ExtV2.Xmm[I]);
    }
    if (HasExtV3) {
        uc_reg_write(Uc, UC_X86_REG_MXCSR, &ExtV3.MxCsr);
        const int DrIds[8] = {
            UC_X86_REG_DR0, UC_X86_REG_DR1, UC_X86_REG_DR2, UC_X86_REG_DR3,
            UC_X86_REG_DR4, UC_X86_REG_DR5, UC_X86_REG_DR6, UC_X86_REG_DR7
        };
        for (int I = 0; I < 8; I++) uc_reg_write(Uc, DrIds[I], &ExtV3.Dr[I]);
        UnicornEmu::ImportMsrSnapshot(Uc, GlobalMsrs, EngineMsrs, MsrBiases);
        UnicornEmu::SetEngineIrql(Uc, ExtV3.EngineIrql);
        uint64_t Cr8Val = ExtV3.EngineIrql;
        uc_reg_write(Uc, UC_X86_REG_CR8, &Cr8Val);
        uint64_t GsBase = HasExtV2 ? ExtV2.GsBase : KPCR_BASE_UC;
        if (GsBase) {
            if (auto* HostIrql = (uint8_t*)UnicornMem::UcToHost(GsBase + 0x50ULL)) {
                *HostIrql = ExtV3.EngineIrql;
            }
        }
        if (ExtV3.DriverUnload != 0) {
            if (DrvObjHost) {
                DrvObjHost->DriverUnload = (decltype(DrvObjHost->DriverUnload))ExtV3.DriverUnload;
            }
            drvObj.DriverUnload = (decltype(drvObj.DriverUnload))ExtV3.DriverUnload;
            KevlarTelemetry::SetDriverUnloadAddr(ExtV3.DriverUnload);
        }
        if (ExtV3.DriverEntryCompleted) {
            KevlarTelemetry::SetDriverEntryResult(true, (uint32_t)ExtV3.DriverEntryStatus);
        }
        RestoreSnapshotVirtualClockState(ExtV3.VirtualSleepBias100Ns, ExtV3.LastIssuedTsc);
    }
    if (HasExtV4) {
        detail::RestoreV4SysRegs(Uc, ExtV4);
        if (!detail::LoadSnapshotV4Sidecars(Root, ExtV4.PoolMetaCount, ExtV4.HandleMetaCount, ExtV4.ObjDirMetaCount)) {
            return false;
        }
    }
    if (OutRestoredRip) *OutRestoredRip = Hdr.Regs[16];

    CopyTreeSafe(Root / "vfs", VirtualFs::GetVfsRoot());
    CopyTreeSafe(Root / "vreg", VirtualFs::GetVregRoot());
    {
        std::ifstream CbIn(Root / "callbacks.tsv", std::ios::binary);
        if (CbIn.is_open()) {
            PsNotifyManager::ResetAll();
            ResetDebugPrintCallbacks();
            ResetBugCheckState();
            ObCallbackManager::ResetAll();
            CmCallbackManager::ResetAll();
            SeImageVerifyManager::ResetAll();
            FltResetSnapshotState();
            NetWfpWsk::ResetAll();
            ExCallbackResetSnapshotState();
            KeDrainAllTimersAndDpcs(200);
            ExResetTimerSubsystem();
            UnicornThread::ResetSnapshotThreads();
            VirtualFs::ResetVfsHandles();
            IoResetDeviceStackAndShutdownState();
            IoResetPnpAndDeviceInterfaces();
            IoResetCsqAndReinitState();
            IoResetCancelAndCompletionState();
            MmResetPagableSectionState();
            KeResetApcSubsystem();
            KeResetProcessorChangeCallbacks();
            KeResetAffinityAndBoundState();
            std::string CLine;
            while (std::getline(CbIn, CLine)) {
                if (!CLine.empty() && CLine.back() == '\r') CLine.pop_back();
                if (CLine.empty() || CLine[0] == '#') continue;
                std::istringstream CIss(CLine);
                std::string Kind;
                if (!(CIss >> Kind)) continue;
                if (Kind == "proc" || Kind == "thread" || Kind == "image") {
                    std::string SVal, SMeta;
                    if (CIss >> SVal >> SMeta) {
                        PsNotifyManager::ImportSnapshotRow(
                            Kind, _strtoui64(SVal.c_str(), nullptr, 16), _strtoui64(SMeta.c_str(), nullptr, 16));
                    }
                } else if (Kind == "dbgprint") {
                    std::string SVal;
                    if (CIss >> SVal) {
                        ImportDebugPrintCallbackSnapshot(_strtoui64(SVal.c_str(), nullptr, 16));
                    }
                } else if (Kind == "bugcheck" || Kind == "bugcheck_reason") {
                    std::string SVal;
                    if (CIss >> SVal) {
                        ImportBugCheckSnapshotRow(Kind, _strtoui64(SVal.c_str(), nullptr, 16));
                    }
                } else if (Kind == "ob_set") {
                    std::string SHandle, SVer, SRegCtx, SHexAlt;
                    if (CIss >> SHandle >> SVer >> SRegCtx >> SHexAlt) {
                        ObCallbackManager::ImportSetSnapshotRow(
                            _strtoui64(SHandle.c_str(), nullptr, 16),
                            (uint16_t)strtoul(SVer.c_str(), nullptr, 16),
                            _strtoui64(SRegCtx.c_str(), nullptr, 16),
                            SHexAlt);
                    }
                } else if (Kind == "ob_op") {
                    std::string SHandle, STypePtr, SOps, SPre, SPost;
                    if (CIss >> SHandle >> STypePtr >> SOps >> SPre >> SPost) {
                        ObCallbackManager::ImportOpSnapshotRow(
                            _strtoui64(SHandle.c_str(), nullptr, 16),
                            _strtoui64(STypePtr.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SOps.c_str(), nullptr, 16),
                            _strtoui64(SPre.c_str(), nullptr, 16),
                            _strtoui64(SPost.c_str(), nullptr, 16));
                    }
                } else if (Kind == "cm") {
                    std::string SCookie, SFn, SCtx, SHexAlt;
                    if (CIss >> SCookie >> SFn >> SCtx >> SHexAlt) {
                        CmCallbackManager::ImportSnapshotRow(
                            (int64_t)_strtoui64(SCookie.c_str(), nullptr, 16),
                            _strtoui64(SFn.c_str(), nullptr, 16),
                            _strtoui64(SCtx.c_str(), nullptr, 16),
                            SHexAlt);
                    }
                } else if (Kind == "se_image_verify") {
                    std::string SHandle, SImgType, SCbType, SFn, SCtx;
                    if (CIss >> SHandle >> SImgType >> SCbType >> SFn >> SCtx) {
                        SeImageVerifyManager::ImportSnapshotRow(
                            _strtoui64(SHandle.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SImgType.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SCbType.c_str(), nullptr, 16),
                            _strtoui64(SFn.c_str(), nullptr, 16),
                            _strtoui64(SCtx.c_str(), nullptr, 16));
                    }
                } else if (Kind == "flt") {
                    std::string SFilter, SUnload, SInvoked;
                    if (CIss >> SFilter >> SUnload >> SInvoked) {
                        std::string SDrv, SStarted, SFlags, SVer;
                        uint64_t DrvObjUc = 0;
                        bool Started = false;
                        uint32_t Flags = 0;
                        uint16_t Ver = 0x0202;
                        if (CIss >> SDrv >> SStarted >> SFlags >> SVer) {
                            DrvObjUc = _strtoui64(SDrv.c_str(), nullptr, 16);
                            Started = (strtoul(SStarted.c_str(), nullptr, 16) != 0);
                            Flags = (uint32_t)strtoul(SFlags.c_str(), nullptr, 16);
                            Ver = (uint16_t)strtoul(SVer.c_str(), nullptr, 16);
                        }
                        FltImportSnapshotRow(
                            _strtoui64(SFilter.c_str(), nullptr, 16),
                            _strtoui64(SUnload.c_str(), nullptr, 16),
                            strtoul(SInvoked.c_str(), nullptr, 16) != 0,
                            DrvObjUc, Started, Flags, Ver);
                    }
                } else if (Kind == "flt_op") {
                    std::string SFilter, SMajor, SFlags, SPre, SPost;
                    if (CIss >> SFilter >> SMajor >> SFlags >> SPre >> SPost) {
                        FltImportOpSnapshotRow(
                            _strtoui64(SFilter.c_str(), nullptr, 16),
                            (uint8_t)strtoul(SMajor.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SFlags.c_str(), nullptr, 16),
                            _strtoui64(SPre.c_str(), nullptr, 16),
                            _strtoui64(SPost.c_str(), nullptr, 16));
                    }
                } else if (Kind == "flt_vol") {
                    std::string SVol, SDisk, SDevType, SFsType, SHexName;
                    if (CIss >> SVol >> SDisk >> SDevType >> SFsType >> SHexName) {
                        FltImportVolumeSnapshotRow(
                            _strtoui64(SVol.c_str(), nullptr, 16),
                            _strtoui64(SDisk.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SDevType.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SFsType.c_str(), nullptr, 16),
                            SHexName);
                    }
                } else if (Kind == "flt_inst") {
                    std::string SInst, SFilter, SVol, SAttached;
                    if (CIss >> SInst >> SFilter >> SVol >> SAttached) {
                        FltImportInstanceSnapshotRow(
                            _strtoui64(SInst.c_str(), nullptr, 16),
                            _strtoui64(SFilter.c_str(), nullptr, 16),
                            _strtoui64(SVol.c_str(), nullptr, 16),
                            strtoul(SAttached.c_str(), nullptr, 16) != 0);
                    }
                } else if (Kind == "flt_port") {
                    std::string SPort, SFilter, SCookie, SConn, SDis, SMsg, SMax, SHexName;
                    if (CIss >> SPort >> SFilter >> SCookie >> SConn >> SDis >> SMsg >> SMax >> SHexName) {
                        FltImportPortSnapshotRow(
                            _strtoui64(SPort.c_str(), nullptr, 16),
                            _strtoui64(SFilter.c_str(), nullptr, 16),
                            _strtoui64(SCookie.c_str(), nullptr, 16),
                            _strtoui64(SConn.c_str(), nullptr, 16),
                            _strtoui64(SDis.c_str(), nullptr, 16),
                            _strtoui64(SMsg.c_str(), nullptr, 16),
                            (int32_t)strtol(SMax.c_str(), nullptr, 10),
                            SHexName);
                    }
                } else if (Kind == "wfp_callout") {
                    std::string SId, SVer, SFlags, SCls, SNot, SDel, SGuid;
                    if (CIss >> SId >> SVer >> SFlags >> SCls >> SNot >> SDel >> SGuid) {
                        NetWfpWsk::ImportSnapshotRow(
                            (uint32_t)strtoul(SId.c_str(), nullptr, 10),
                            (uint32_t)strtoul(SVer.c_str(), nullptr, 10),
                            (uint32_t)strtoul(SFlags.c_str(), nullptr, 16),
                            _strtoui64(SCls.c_str(), nullptr, 16),
                            _strtoui64(SNot.c_str(), nullptr, 16),
                            _strtoui64(SDel.c_str(), nullptr, 16),
                            SGuid);
                    }
                } else if (Kind == "ex_named") {
                    std::string SCoUc, SHexName;
                    if (CIss >> SCoUc >> SHexName) {
                        ExCallbackImportNamedRow(_strtoui64(SCoUc.c_str(), nullptr, 16), SHexName);
                    }
                } else if (Kind == "ex_reg") {
                    std::string SCoUc, SRegUc;
                    if (CIss >> SCoUc >> SRegUc) {
                        ExCallbackImportRegistrationRow(
                            _strtoui64(SCoUc.c_str(), nullptr, 16),
                            _strtoui64(SRegUc.c_str(), nullptr, 16));
                    }
                } else if (Kind == "shutdown") {
                    std::string SDevUc;
                    if (CIss >> SDevUc) {
                        IoImportShutdownSnapshotRow(_strtoui64(SDevUc.c_str(), nullptr, 16));
                    }
                } else if (Kind == "dev_ifc") {
                    std::string SPdo, SGuid, SEnabled, SRefHex, SLinkHex;
                    if (CIss >> SPdo >> SGuid >> SEnabled >> SRefHex >> SLinkHex) {
                        IoImportDeviceInterfaceSnapshotRow(
                            _strtoui64(SPdo.c_str(), nullptr, 16),
                            SGuid,
                            strtoul(SEnabled.c_str(), nullptr, 10) != 0,
                            SRefHex,
                            SLinkHex);
                    }
                } else if (Kind == "pnp_notify") {
                    std::string SEntry, SCat, SFlags, SGuid, STargetFo, SDrv, SCb, SCtx;
                    if (CIss >> SEntry >> SCat >> SFlags >> SGuid >> STargetFo >> SDrv >> SCb >> SCtx) {
                        IoImportPnpNotifySnapshotRow(
                            _strtoui64(SEntry.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SCat.c_str(), nullptr, 16),
                            (ULONG)strtoul(SFlags.c_str(), nullptr, 16),
                            SGuid,
                            _strtoui64(STargetFo.c_str(), nullptr, 16),
                            _strtoui64(SDrv.c_str(), nullptr, 16),
                            _strtoui64(SCb.c_str(), nullptr, 16),
                            _strtoui64(SCtx.c_str(), nullptr, 16));
                    }
                } else if (Kind == "bound_cb") {
                    std::string SHandle, SRoutine;
                    if (CIss >> SHandle >> SRoutine) {
                        KeImportBoundCallbackSnapshotRow(
                            _strtoui64(SHandle.c_str(), nullptr, 16),
                            _strtoui64(SRoutine.c_str(), nullptr, 16));
                    }
                } else if (Kind == "nmi_cb") {
                    std::string SHandle, SRoutine, SCtx;
                    if (CIss >> SHandle >> SRoutine >> SCtx) {
                        KeImportNmiCallbackSnapshotRow(
                            _strtoui64(SHandle.c_str(), nullptr, 16),
                            _strtoui64(SRoutine.c_str(), nullptr, 16),
                            _strtoui64(SCtx.c_str(), nullptr, 16));
                    }
                } else if (Kind == "snap_thread") {
                    std::string STid, SEth, SOwnerPid, SStart, SCtx;
                    if (CIss >> STid >> SEth >> SOwnerPid) {
                        uint64_t StartVa = 0, StartCtx = 0;
                        if (CIss >> SStart) StartVa = _strtoui64(SStart.c_str(), nullptr, 16);
                        if (CIss >> SCtx) StartCtx = _strtoui64(SCtx.c_str(), nullptr, 16);
                        UnicornThread::ImportSnapshotRow(
                            _strtoui64(STid.c_str(), nullptr, 16),
                            _strtoui64(SEth.c_str(), nullptr, 16),
                            _strtoui64(SOwnerPid.c_str(), nullptr, 16),
                            StartVa,
                            StartCtx);
                    }
                } else if (Kind == "ex_timer") {
                    std::string STimer, SCb, SCtx, SAttr;
                    if (CIss >> STimer >> SCb >> SCtx >> SAttr) {
                        ExImportTimerSnapshotRow(
                            _strtoui64(STimer.c_str(), nullptr, 16),
                            _strtoui64(SCb.c_str(), nullptr, 16),
                            _strtoui64(SCtx.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SAttr.c_str(), nullptr, 16));
                    }
                } else if (Kind == "ktimer") {
                    std::string STimer, SDpc, SIsSys, SDead, SPer;
                    if (CIss >> STimer >> SDpc >> SIsSys >> SDead >> SPer) {
                        KeImportTimerSnapshotRow(
                            _strtoui64(STimer.c_str(), nullptr, 16),
                            _strtoui64(SDpc.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SIsSys.c_str(), nullptr, 10),
                            _strtoi64(SDead.c_str(), nullptr, 10),
                            _strtoi64(SPer.c_str(), nullptr, 10));
                    }
                } else if (Kind == "proc_change") {
                    std::string SHandle, SFn, SCtx, SFlags;
                    if (CIss >> SHandle >> SFn >> SCtx >> SFlags) {
                        KeImportProcessorChangeSnapshotRow(
                            _strtoui64(SHandle.c_str(), nullptr, 16),
                            _strtoui64(SFn.c_str(), nullptr, 16),
                            _strtoui64(SCtx.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SFlags.c_str(), nullptr, 16));
                    }
                } else if (Kind == "sys_time_offset") {
                    long long OffVal = 0;
                    if (CIss >> OffVal) {
                        SetVirtualSystemTimeOffset100Ns((int64_t)OffVal);
                    }
                } else if (Kind == "timer_res") {
                    unsigned ResVal = 156250u;
                    if (CIss >> ResVal) {
                        SetVirtualTimerResolution100Ns((uint32_t)ResVal, ResVal < 156250u);
                    }
                } else if (Kind == "vfs_handle") {
                    std::string SGuest, SAccess, SShare, SOpts, SIsDir, SOff, SHexRel;
                    if (CIss >> SGuest >> SAccess >> SShare >> SOpts >> SIsDir >> SOff >> SHexRel) {
                        VirtualFs::ImportVfsHandleSnapshotRow(
                            _strtoui64(SGuest.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SAccess.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SShare.c_str(), nullptr, 16),
                            (uint32_t)strtoul(SOpts.c_str(), nullptr, 16),
                            strtoul(SIsDir.c_str(), nullptr, 10) != 0,
                            (int64_t)_strtoi64(SOff.c_str(), nullptr, 10),
                            SHexRel);
                    }
                }
            }
        }
    }
    if (auto* RestoredEth = (_ETHREAD*)UnicornMem::UcToHost(ETHREAD_BASE_UC)) {
        if (RestoredEth->Tcb.State != 4) {
            RestoredEth->Tcb.MiscFlags |= 0x4000; // ApcQueueable for pre-R8 snapshots
        }
    }
    Logger::Log("{GRN}[SNAPSHOT] Loaded %u memory regions (%u devices) from %s{RESET}\n", Restored, Hdr.DeviceCount, DirPath.c_str());
    return true;
}

} // namespace KevlarSnapshot
