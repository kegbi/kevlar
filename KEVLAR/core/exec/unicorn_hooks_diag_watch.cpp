#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <filesystem>
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include "core/diagnostics/diag_center.h"
#include "core/process/unicorn_threading.h"
#include "host/providers/provider.h"
#include <PEMapper/pefile.h>
#include <algorithm>
#include <shared_mutex>

void UnicornEmu::Hooks::OnNtoskrnlRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    NtoskrnlReadCount.fetch_add(1, std::memory_order_relaxed);

    bool FoundMod = false;
    for (auto& Mod : UnicornEmu::MappedSysMods) {
        std::string NameLower = Mod.Name;
        for (auto& C : NameLower) C = tolower(C);
        if (NameLower.find("ntoskrnl") == std::string::npos)
            continue;

        FoundMod = true;
        uint64_t Rva = Addr - Mod.UcBase;

        if (Rva < 0x200000) {
            uint64_t ModHost = (uint64_t)UnicornMem::UcToHost(Mod.UcBase);
            uint32_t ExpDirRva = 0, ExpDirSize = 0;
            uint32_t AddrOfFuncsRva = 0, NumFuncs = 0;
            uint32_t AddrOfOrdsRva = 0, NumNames = 0;
            if (ModHost) {
                auto Dos = (PIMAGE_DOS_HEADER)ModHost;
                auto Nt = (PIMAGE_NT_HEADERS)(ModHost + Dos->e_lfanew);
                ExpDirRva = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
                ExpDirSize = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
                if (ExpDirRva && ExpDirRva + sizeof(IMAGE_EXPORT_DIRECTORY) <= Mod.Size) {
                    auto ExpDir = (PIMAGE_EXPORT_DIRECTORY)(ModHost + ExpDirRva);
                    AddrOfFuncsRva = ExpDir->AddressOfFunctions;
                    NumFuncs = ExpDir->NumberOfFunctions;
                    AddrOfOrdsRva = ExpDir->AddressOfNameOrdinals;
                    NumNames = ExpDir->NumberOfNames;
                }
            }
            if (Rva < 0x1000) {
                int CurHdr = NtoskrnlHdrReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
                uint64_t Rip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                uint64_t ReadVal = 0;
                if (Size <= 8) {
                    void* HostPtr = UnicornMem::UcToHost(Addr);
                    if (HostPtr)
                        memcpy(&ReadVal, HostPtr, Size);
                }
                if (HdrFirstLogged.load(std::memory_order_relaxed) < 50) {
                    HdrFirstLogged.fetch_add(1, std::memory_order_relaxed);
                    Logger::Log("{GRY}[HDR #%d] RVA=0x%llx size=%d val=0x%llx RIP=0x%llx{RESET}\n",
                        CurHdr, Rva, Size, ReadVal, Rip);
                }
                int Slot = HdrRingIdx.fetch_add(1, std::memory_order_relaxed);
                HdrRingBuf[Slot % 64] = { Rva, Size, ReadVal, Rip };
            }
            else if (ExpDirRva && Rva >= ExpDirRva && Rva < ExpDirRva + ExpDirSize) {
                int CurEdata = NtoskrnlEdataReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
                uint64_t Rip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                uint64_t ReadVal = 0;
                if (Size <= 8) {
                    void* HostPtr = UnicornMem::UcToHost(Addr);
                    if (HostPtr)
                        memcpy(&ReadVal, HostPtr, Size);
                }
                if (EdataFirstLogged.load(std::memory_order_relaxed) < 30) {
                    EdataFirstLogged.fetch_add(1, std::memory_order_relaxed);
                    Logger::Log("{GRY}[EDATA #%d] RVA=0x%llx size=%d val=0x%llx RIP=0x%llx{RESET}\n",
                        CurEdata, Rva, Size, ReadVal, Rip);
                }
                int ESlot = EdataRingIdx.fetch_add(1, std::memory_order_relaxed);
                EdataRingBuf[ESlot % 32] = { Rva, Size, ReadVal, Rip };

                if (Size == 2 && AddrOfOrdsRva && Rva >= AddrOfOrdsRva && Rva < AddrOfOrdsRva + (uint64_t)NumNames * 2) {
                    OrdinalReadCount.fetch_add(1, std::memory_order_relaxed);
                    uint16_t Ord = (uint16_t)(ReadVal & 0xFFFF);
                    int OSlot = OrdRingIdx.fetch_add(1, std::memory_order_relaxed);
                    auto& Rec = OrdRingBuf[OSlot % 64];
                    Rec.NameRva = 0;
                    Rec.Ordinal = Ord;
                    Rec.FuncRva = 0;
                    Rec.Rip = Rip;
                }
                if (Size == 4 && AddrOfFuncsRva && Rva >= AddrOfFuncsRva && Rva < AddrOfFuncsRva + (uint64_t)NumFuncs * 4) {
                    FuncAddrReadCount.fetch_add(1, std::memory_order_relaxed);
                    uint32_t FuncRva = (uint32_t)(ReadVal & 0xFFFFFFFF);
                    uint16_t LastOrdinal = 0;
                    bool HaveLastOrdinal = false;
                    int CurOrdIdx = OrdRingIdx.load(std::memory_order_relaxed);
                    if (CurOrdIdx > 0) {
                        auto& Prev = OrdRingBuf[(CurOrdIdx - 1) % 64];
                        LastOrdinal = Prev.Ordinal;
                        HaveLastOrdinal = true;
                        if (Prev.FuncRva == 0) {
                            Prev.FuncRva = FuncRva;
                        }
                    }

                    const char* ExportName = nullptr;
                    if (Mod.Pe) {
                        ExportName = Mod.Pe->GetExport(FuncRva);
                    }
                    static std::unordered_map<uint32_t, uint32_t> ExportResolveHits;
                    uint32_t& HitCount = ExportResolveHits[FuncRva];
                    HitCount++;
                    if (ExportName && (HitCount == 1 || (HitCount % 50000 == 0))) {
                        if (HaveLastOrdinal) {
                            Logger::Log("{CYN}[EXPORT RESOLVE] ordinal=%u funcRVA=0x%x name=%s RIP=0x%llx{RESET}\n",
                                (uint32_t)LastOrdinal, FuncRva, ExportName, Rip);
                        } else {
                            Logger::Log("{CYN}[EXPORT RESOLVE] funcRVA=0x%x name=%s RIP=0x%llx{RESET}\n",
                                FuncRva, ExportName, Rip);
                        }
                    }
                }
            }
            else if (Rva < KevlarGlobal::LayoutSpans.NtosRdataEndRva) NtoskrnlRdataReadCount.fetch_add(1, std::memory_order_relaxed);
            else if (Rva < KevlarGlobal::LayoutSpans.NtosPdataEndRva) NtoskrnlPdataReadCount.fetch_add(1, std::memory_order_relaxed);
            else NtoskrnlGfidsReadCount.fetch_add(1, std::memory_order_relaxed);
        } else if (Rva < 0xe00000) {
            int CurCode = NtoskrnlCodeReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
            if (CurCode <= 20) {
                uint64_t Rip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                uint64_t ReadVal = 0;
                if (Size <= 8) {
                    void* HostPtr = UnicornMem::UcToHost(Addr);
                    if (HostPtr)
                        memcpy(&ReadVal, HostPtr, Size);
                }
                Logger::Log("{YEL}[NTOS CODE READ] RVA=0x%llx (size=%d, val=0x%llx) at RIP=0x%llx{RESET}\n",
                    Rva, Size, ReadVal, Rip);
            }
        } else {
            NtoskrnlDataReadCount.fetch_add(1, std::memory_order_relaxed);
            uint64_t Rip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
            uint64_t ReadVal = 0;
            if (Size <= 8) {
                void* HostPtr = UnicornMem::UcToHost(Addr);
                if (HostPtr)
                    memcpy(&ReadVal, HostPtr, Size);
            }

            bool IsPatchedExport = false;
            {
                std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                for (auto& [Name, Ptr] : Provider::data_providers) {
                    uint64_t ExportUcAddr = (uint64_t)Ptr;
                    if (Addr >= ExportUcAddr && Addr < ExportUcAddr + 16) {
                        size_t ExpSize = 8;
                        auto SIt = Provider::data_export_sizes.find(Name);
                        if (SIt != Provider::data_export_sizes.end())
                            ExpSize = SIt->second;
                        Logger::Log("{YEL}[PATCHED EXPORT READ] %s RVA=0x%llx size=%d val=0x%llx (exportSize=%zu) at RIP=0x%llx{RESET}\n",
                            Name.c_str(), Rva, Size, ReadVal, ExpSize, Rip);
                        IsPatchedExport = true;
                        break;
                    }
                }
            }

            if (!IsPatchedExport && NtoskrnlDataReadCount.load(std::memory_order_relaxed) <= 20) {
                Logger::Log("{GRY}[NTOS DATA READ] RVA=0x%llx (size=%d, val=0x%llx) at RIP=0x%llx{RESET}\n",
                    Rva, Size, ReadVal, Rip);
            }
        }

        if (NtoskrnlReadCount.load(std::memory_order_relaxed) % 100000 == 0) {
            Logger::Log("{CYN}[NTOS READS] total=%d hdr=%d rdata=%d pdata=%d idata=%d edata=%d gfids=%d code=%d data=%d{RESET}\n",
                NtoskrnlReadCount.load(std::memory_order_relaxed), NtoskrnlHdrReadCount.load(std::memory_order_relaxed),
                NtoskrnlRdataReadCount.load(std::memory_order_relaxed), NtoskrnlPdataReadCount.load(std::memory_order_relaxed),
                NtoskrnlIdataReadCount.load(std::memory_order_relaxed), NtoskrnlEdataReadCount.load(std::memory_order_relaxed),
                NtoskrnlGfidsReadCount.load(std::memory_order_relaxed), NtoskrnlCodeReadCount.load(std::memory_order_relaxed),
                NtoskrnlDataReadCount.load(std::memory_order_relaxed));
        }

        if (DIAG_IS_ENABLED() && NtoskrnlReadCount.load(std::memory_order_relaxed) <= 512) {
            uint64_t Rip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
            uint64_t ReadVal = 0;
            if (Size <= 8) {
                void* HostPtr = UnicornMem::UcToHost(Addr);
                if (HostPtr) memcpy(&ReadVal, HostPtr, Size);
            }
            NtosReadEvent Ev = {};
            Ev.Base.Sequence = DIAG_SEQ;
            Ev.Base.Rip = Rip;
            Ev.Base.AccessType = ACCESS_READ;
            {
                uint64_t TmpBase = 0;
                uint32_t TmpRva = 0;
                DiagCenter::Instance().ResolveVaToModule(Rip, TmpBase, TmpRva, Ev.Section, sizeof(Ev.Section));
                Ev.Base.ModuleBase = TmpBase;
                Ev.Base.ModuleRva = TmpRva;
            }
            Ev.TargetVa = Addr;
            Ev.TargetRva = (uint32_t)Rva;
            Ev.Size = (uint32_t)Size;
            Ev.Value = ReadVal;
            DiagCenter::Instance().ResolveVaToPeSection(Addr, Ev.Section, sizeof(Ev.Section));
            DiagCenter::Instance().ResolveVaToSymbol(Addr, Ev.Symbol, sizeof(Ev.Symbol));
            DIAG_NTOS_READ(Ev);
        }
        return;
    }
    if (!FoundMod) {
        int CurNoMod = NtoskrnlNoModCount.fetch_add(1, std::memory_order_relaxed) + 1;
        if (CurNoMod <= 5)
            Logger::Log("{RED}[NTOS READ] no module found for addr 0x%llx{RESET}\n", Addr);
    }
}

void UnicornEmu::Hooks::OnKusdRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    int CurKusd = KusdReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
    uint64_t Offset = (Addr >= KUSD_BASE_UC) ? (Addr - KUSD_BASE_UC) : (Addr & 0xFFFULL);

    if (DIAG_IS_ENABLED() && CurKusd <= 256) {
        KusdReadEvent Ev = {};
        Ev.Base.Sequence = DIAG_SEQ;
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        Ev.Base.Rip = Rip;
        Ev.Base.AccessType = ACCESS_READ;
        {
            uint64_t TmpBase = 0;
            uint32_t TmpRva = 0;
            DiagCenter::Instance().ResolveVaToModule(Rip, TmpBase, TmpRva, Ev.FieldName, sizeof(Ev.FieldName));
            Ev.Base.ModuleBase = TmpBase;
            Ev.Base.ModuleRva = TmpRva;
        }
        Ev.Address = Addr;
        Ev.Offset = (uint32_t)Offset;
        Ev.Size = (uint32_t)Size;
        if (Size <= 8) {
            void* HostPtr = UnicornMem::UcToHost(Addr);
            if (HostPtr) memcpy(&Ev.Value, HostPtr, Size);
        }
        const char* FieldName = "???";
        if (Offset == 0x00) FieldName = "TickCount";
        else if (Offset == 0x14) FieldName = "SystemTime";
        else if (Offset == 0x320) FieldName = "TickCountQuad";
        strncpy(Ev.FieldName, FieldName, sizeof(Ev.FieldName) - 1);
        DIAG_KUSD_READ(Ev);
    }

    if ((DiagnosticHooksEnabled || ModuleReadLoggingEnabled) && CurKusd <= 200) {
        uint64_t Rip = 0;
        uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
        if (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000) {
            Logger::Log("  {GRY}KUSD read offset={WHT}0x%03llx {GRY}size=%d RIP=drv+0x%llx{RESET}\n", Offset, Size, Rip - DRIVER_BASE_UC);
        }
    }

    if ((Offset >= 0x08 && Offset < 0x2C) || (Offset >= 0x320 && Offset < 0x32C)) {
        UnicornEmu::UpdateKusdTimeValues();
        return;
    }
}

namespace {
FILE* gModReadFile = nullptr;
std::mutex gModReadFileLock;
std::unordered_map<std::string, uint64_t> gModReadCounts;
} // namespace

void UnicornEmu::CloseModReadLog() {
    std::lock_guard<std::mutex> Guard(gModReadFileLock);
    if (gModReadFile) {
        fflush(gModReadFile);
        fclose(gModReadFile);
        gModReadFile = nullptr;
    }
    gModReadCounts.clear();
}

void UnicornEmu::Hooks::OnSysModRead(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    int CurSysMod = SysModReadCount.fetch_add(1, std::memory_order_relaxed) + 1;

    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);

    bool IsDriverCaller = (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL);

    for (auto& Mod : UnicornEmu::MappedSysMods) {
        std::string NameLower = Mod.Name;
        for (auto& C : NameLower) C = tolower(C);
        if (NameLower.find("ntoskrnl") != std::string::npos)
            continue;

        if (Addr >= Mod.UcBase && Addr < Mod.UcBase + Mod.Size) {
            uint64_t Rva = Addr - Mod.UcBase;

            if (ModuleReadLoggingEnabled && IsDriverCaller) {
                std::lock_guard<std::mutex> Guard(gModReadFileLock);
                if (!gModReadFile) {
                    std::string OutDir = KevlarGlobal::GetOutDir();
                    if (!OutDir.empty() && OutDir.back() != '\\' && OutDir.back() != '/') {
                        OutDir.push_back('\\');
                    }
                    if (!OutDir.empty()) {
                        std::error_code Ec;
                        std::filesystem::create_directories(OutDir, Ec);
                    }
                    std::string LogPath = OutDir + "modreads.tsv";
                    gModReadFile = fopen(LogPath.c_str(), "w");
                    if (gModReadFile)
                        fprintf(gModReadFile, "module\trva\tsize\tcaller_rva\n");
                }

                gModReadCounts[Mod.Name]++;

                if (gModReadFile && gModReadCounts[Mod.Name] <= 10000) {
                    fprintf(gModReadFile, "%s\t0x%llx\t%d\t0x%llx\n",
                        Mod.Name.c_str(), Rva, Size, Rip - DRIVER_BASE_UC);
                    if (CurSysMod % 1000 == 0)
                        fflush(gModReadFile);
                }
            }

            if (DiagnosticHooksEnabled && CurSysMod <= 500) {
                Logger::Log("{MAG}[SYSMOD READ] %s RVA=0x%llx size=%d at RIP=0x%llx{RESET}\n",
                    Mod.Name.c_str(), Rva, Size, Rip);
            }
            return;
        }
    }
}

namespace {
struct KstructNamedRange {
    uint64_t Base = 0;
    uint64_t Size = 0;
    std::string Name;
};

std::shared_mutex gKstructWatchLock;
std::vector<KstructNamedRange> gDynamicKstructRanges;
std::vector<std::pair<uint64_t, uint64_t>> gDynamicKstructHookRegions;
std::mutex gKstructEngineLock;
std::unordered_map<uc_engine*, size_t> gEngineKstructHookCount;

bool IsKstructSyncSafeOnCurrentThread(uc_engine* Uc) {
    if (!Uc) return false;
    return (Uc == UnicornThread::GetCurrentEngine()) ||
           (Uc == UnicornEmu::PrimaryEngine && UnicornEmu::IsPrimaryEngineSafeOnCurrentThread());
}

void OnDynamicKstructProfile(uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
    (void)UserData;
    if (KevlarGlobal::ProfileKstructPath.empty()) return;

    std::string MatchedName;
    uint64_t Offset = 0;
    {
        std::shared_lock<std::shared_mutex> Guard(gKstructWatchLock);
        auto It = std::upper_bound(
            gDynamicKstructRanges.begin(),
            gDynamicKstructRanges.end(),
            Addr,
            [](uint64_t Target, const KstructNamedRange& R) { return Target < R.Base; });
        if (It == gDynamicKstructRanges.begin()) return;
        --It;
        if (Addr < It->Base || Addr >= It->Base + It->Size) return;
        MatchedName = It->Name;
        Offset = Addr - It->Base;
    }

    const bool IsWrite = (Type == UC_MEM_WRITE);
    uint64_t Val = 0;
    if (IsWrite) {
        Val = (uint64_t)Value;
    } else if (Size > 0 && Size <= 8) {
        void* HostPtr = UnicornMem::UcToHost(Addr);
        if (HostPtr) memcpy(&Val, HostPtr, (size_t)Size);
    }
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    const uint64_t CallerRva = (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) ? (Rip - DRIVER_BASE_UC) : Rip;
    KevlarTelemetry::RecordKstructAccess(MatchedName.c_str(), Offset, (uint32_t)Size, IsWrite, Val, CallerRva);
}
} // namespace

std::atomic<uint64_t> UnicornEmu::KstructWatchEpoch{ 0 };

void UnicornEmu::SyncKstructWatchesOnEngine(uc_engine* Uc) {
    if (!Uc || KevlarGlobal::ProfileKstructPath.empty()) return;

    std::vector<std::pair<uint64_t, uint64_t>> Pending;
    size_t TotalCount = 0;
    {
        std::lock_guard<std::mutex> EngGuard(gKstructEngineLock);
        std::shared_lock<std::shared_mutex> WatchGuard(gKstructWatchLock);
        TotalCount = gDynamicKstructHookRegions.size();
        size_t StartIdx = 0;
        auto It = gEngineKstructHookCount.find(Uc);
        if (It != gEngineKstructHookCount.end()) StartIdx = It->second;
        if (StartIdx >= TotalCount) return;
        Pending.assign(gDynamicKstructHookRegions.begin() + (ptrdiff_t)StartIdx, gDynamicKstructHookRegions.end());
        gEngineKstructHookCount[Uc] = TotalCount;
    }

    using KstructFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
    static KstructFn DynKstructPtr = OnDynamicKstructProfile;
    for (const auto& Reg : Pending) {
        if (Reg.first == 0 || Reg.second == 0) continue;
        uc_hook Hh = 0;
        uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)DynKstructPtr, nullptr,
            Reg.first, Reg.first + Reg.second - 1);
    }
}

void UnicornEmu::RegisterKstructWatchHookRegion(uc_engine* Uc, uint64_t BaseUc, uint64_t Size) {
    if (KevlarGlobal::ProfileKstructPath.empty() || !BaseUc || Size == 0) return;
    {
        std::unique_lock<std::shared_mutex> Guard(gKstructWatchLock);
        gDynamicKstructHookRegions.emplace_back(BaseUc, Size);
    }
    KstructWatchEpoch.fetch_add(1, std::memory_order_release);
    if (IsKstructSyncSafeOnCurrentThread(Uc)) {
        SyncKstructWatchesOnEngine(Uc);
    }
}

void UnicornEmu::RegisterKstructWatch(uc_engine* Uc, uint64_t BaseUc, uint64_t Size, const std::string& Name, bool InstallHookRegion) {
    if (KevlarGlobal::ProfileKstructPath.empty() || !BaseUc || Size == 0 || Name.empty()) return;
    {
        std::unique_lock<std::shared_mutex> Guard(gKstructWatchLock);
        auto It = std::lower_bound(
            gDynamicKstructRanges.begin(),
            gDynamicKstructRanges.end(),
            BaseUc,
            [](const KstructNamedRange& R, uint64_t Target) { return R.Base < Target; });
        if (It != gDynamicKstructRanges.end() && It->Base == BaseUc) {
            It->Size = Size;
            It->Name = Name;
        } else {
            gDynamicKstructRanges.insert(It, KstructNamedRange{ BaseUc, Size, Name });
        }
        if (InstallHookRegion) {
            gDynamicKstructHookRegions.emplace_back(BaseUc, Size);
        }
    }
    KstructWatchEpoch.fetch_add(1, std::memory_order_release);
    if (InstallHookRegion && IsKstructSyncSafeOnCurrentThread(Uc)) {
        SyncKstructWatchesOnEngine(Uc);
    }
}

void UnicornEmu::UnregisterKstructWatch(uint64_t BaseUc) {
    if (KevlarGlobal::ProfileKstructPath.empty() || !BaseUc) return;
    bool Removed = false;
    {
        std::unique_lock<std::shared_mutex> Guard(gKstructWatchLock);
        auto It = std::lower_bound(
            gDynamicKstructRanges.begin(),
            gDynamicKstructRanges.end(),
            BaseUc,
            [](const KstructNamedRange& R, uint64_t Target) { return R.Base < Target; });
        if (It != gDynamicKstructRanges.end() && It->Base == BaseUc) {
            gDynamicKstructRanges.erase(It);
            Removed = true;
        }
    }
    if (Removed) {
        KstructWatchEpoch.fetch_add(1, std::memory_order_release);
    }
}

void UnicornEmu::ClearEngineKstructWatches(uc_engine* Uc) {
    std::lock_guard<std::mutex> EngGuard(gKstructEngineLock);
    if (!Uc) {
        gEngineKstructHookCount.clear();
    } else {
        gEngineKstructHookCount.erase(Uc);
    }
}

void UnicornEmu::ResetKstructWatches() {
    {
        std::lock_guard<std::mutex> EngGuard(gKstructEngineLock);
        std::unique_lock<std::shared_mutex> WatchGuard(gKstructWatchLock);
        gDynamicKstructRanges.clear();
        gDynamicKstructHookRegions.clear();
        gEngineKstructHookCount.clear();
    }
    KstructWatchEpoch.fetch_add(1, std::memory_order_release);
}

void UnicornEmu::InstallDiagTraceAndWatchHooks(uc_engine* Uc) {
    if (!KevlarGlobal::ProfileKstructPath.empty()) {
        static auto OnKstructProfile = [](uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
            (void)UserData;
            const char* StructName = nullptr;
            uint64_t Offset = 0;
            if (Addr >= KPCR_BASE_UC && Addr < KPRCB_BASE_UC) {
                StructName = "KPCR"; Offset = Addr - KPCR_BASE_UC;
            } else if (Addr >= KPRCB_BASE_UC && Addr < ETHREAD_BASE_UC) {
                StructName = "KPRCB"; Offset = Addr - KPRCB_BASE_UC;
            } else if (Addr >= ETHREAD_BASE_UC && Addr < EPROCESS_BASE_UC) {
                StructName = "ETHREAD"; Offset = Addr - ETHREAD_BASE_UC;
            } else if (Addr >= EPROCESS_BASE_UC && Addr < DRIVER_OBJ_BASE_UC) {
                StructName = "EPROCESS"; Offset = Addr - EPROCESS_BASE_UC;
            } else if (Addr >= DRIVER_OBJ_BASE_UC && Addr < REGISTRY_PATH_BASE_UC) {
                StructName = "DRIVER_OBJECT"; Offset = Addr - DRIVER_OBJ_BASE_UC;
            } else if (Addr >= KUSD_BASE_UC && Addr < KUSD_BASE_UC + 0x1000ULL) {
                StructName = "KUSER_SHARED_DATA"; Offset = Addr - KUSD_BASE_UC;
            } else if (Addr >= GDT_BASE_UC && Addr < IDT_BASE_UC) {
                StructName = "GDT"; Offset = Addr - GDT_BASE_UC;
            } else if (Addr >= IDT_BASE_UC && Addr < IDT_BASE_UC + 0x1000ULL) {
                StructName = "IDT"; Offset = Addr - IDT_BASE_UC;
            }
            if (!StructName) return;

            bool IsWrite = (Type == UC_MEM_WRITE);
            uint64_t Val = 0;
            if (IsWrite) {
                Val = (uint64_t)Value;
            } else if (Size > 0 && Size <= 8) {
                void* HostPtr = UnicornMem::UcToHost(Addr);
                if (HostPtr) memcpy(&Val, HostPtr, (size_t)Size);
            }
            uint64_t Rip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
            uint64_t CallerRva = (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) ? (Rip - DRIVER_BASE_UC) : Rip;
            KevlarTelemetry::RecordKstructAccess(StructName, Offset, (uint32_t)Size, IsWrite, Val, CallerRva);
        };
        using KstructFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
        static KstructFn KstructPtr = OnKstructProfile;
        uc_hook HhKs1, HhKs2, HhKs3;
        uc_hook_add(Uc, &HhKs1, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)KstructPtr, nullptr, KPCR_BASE_UC, REGISTRY_PATH_BASE_UC - 1);
        uc_hook_add(Uc, &HhKs2, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)KstructPtr, nullptr, GDT_BASE_UC, IDT_BASE_UC + 0x1000ULL - 1);
        uc_hook_add(Uc, &HhKs3, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)KstructPtr, nullptr, KUSD_BASE_UC, KUSD_BASE_UC + 0x1000ULL - 1);
        SyncKstructWatchesOnEngine(Uc);
    }
}
