#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include <PEMapper/pefile.h>
#include "host/providers/provider.h"
#include "host/providers/ntoskrnl_provider.h"
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "core/exception/seh_dispatch.h"
#include "core/debug/gdb_stub.h"
#include "api/nt/nt_memory.h"
#include "api/ke/ke_misc.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <SymParser/symparser.hpp>
#include <intrin.h>
#include <unordered_set>

std::atomic<int> DrvObjReadCount{0};

static bool UcReadU64(uc_engine* Uc, uint64_t UcAddr, uint64_t& Out) {
    void* Host = UnicornMem::UcToHost(UcAddr);
    if (Host) {
        Out = *(uint64_t*)Host;
        return true;
    }
    uc_err Err = uc_mem_read(Uc, UcAddr, &Out, 8);
    return Err == UC_ERR_OK;
}

static bool UcReadApiFrame(uc_engine* Uc, uint64_t Rsp, uint64_t& OutRetRip, uint64_t (&OutArgs)[12]) {
    // [RSP] = RetRip, [RSP+0x28 .. RSP+0x88) = 12 stack args (136 bytes total)
    static constexpr size_t kFrameSize = 0x28 + 12 * 8;
    uint64_t Base = 0, AllocSize = 0;
    void* Host = nullptr;
    if (UnicornMem::FindAllocation(Rsp, Base, Host, AllocSize) && Host &&
        (Rsp - Base) + kFrameSize <= AllocSize) {
        const uint8_t* P = static_cast<const uint8_t*>(Host) + (Rsp - Base);
        memcpy(&OutRetRip, P, 8);
        memcpy(OutArgs, P + 0x28, 12 * 8);
        return true;
    }
    uint8_t Buf[kFrameSize] = {};
    if (uc_mem_read(Uc, Rsp, Buf, kFrameSize) == UC_ERR_OK) {
        memcpy(&OutRetRip, Buf, 8);
        memcpy(OutArgs, Buf + 0x28, 12 * 8);
        return true;
    }
    OutRetRip = 0;
    UcReadU64(Uc, Rsp, OutRetRip);
    for (int I = 0; I < 12; ++I) {
        OutArgs[I] = 0;
        UcReadU64(Uc, Rsp + 0x28 + I * 8, OutArgs[I]);
    }
    return false;
}

namespace {
std::mutex gSysModMissMu;
std::unordered_set<uint64_t> gSysModMissCache;
}

void UnicornEmu::ClearSysModMissCache() {
    std::lock_guard<std::mutex> Guard(gSysModMissMu);
    gSysModMissCache.clear();
}
std::atomic<int> ModListReadCount{0};
std::atomic<int> NtoskrnlReadCount{0};
std::atomic<int> NtoskrnlCodeReadCount{0};
std::atomic<int> NtoskrnlEdataReadCount{0};
std::atomic<int> NtoskrnlDataReadCount{0};
std::atomic<int> NtoskrnlGapReadCount{0};
std::atomic<int> NtoskrnlNoModCount{0};
std::atomic<int> NtoskrnlHdrReadCount{0};
std::atomic<int> NtoskrnlRdataReadCount{0};
std::atomic<int> NtoskrnlPdataReadCount{0};
std::atomic<int> NtoskrnlIdataReadCount{0};
std::atomic<int> NtoskrnlGfidsReadCount{0};
HdrReadEntry HdrRingBuf[64];
std::atomic<int> HdrRingIdx{0};
std::atomic<int> HdrFirstLogged{0};
std::atomic<int> DrvSelfReadCount{0};
std::atomic<int> DrvSelfHdrReadCount{0};
std::atomic<int> DrvSelfIatReadCount{0};
EdataReadEntry EdataRingBuf[32];
std::atomic<int> EdataRingIdx{0};
OrdReadEntry OrdRingBuf[64];
std::atomic<int> OrdRingIdx{0};
std::atomic<int> OrdinalReadCount{0};
std::atomic<int> FuncAddrReadCount{0};
std::atomic<int> EdataFirstLogged{0};
RipRaxEntry RipRingBuf[RIP_RING_SIZE];
std::atomic<int> RipRingIdx{0};
std::atomic<uint64_t> RipRingTotal{0};
SysModCallEntry SysModRing[SYSMOD_RING_SIZE];
std::atomic<int> SysModRingIdx{0};

static bool DecodeX64SsdtEntry(
    uint64_t TableRva,
    int32_t RawEntry,
    uint64_t ModuleSize,
    uint64_t& OutTargetRva,
    uint8_t& OutStackArgCount)
{
    const int64_t RelOffset = ((int64_t)RawEntry) >> 4;
    const int64_t TargetSigned = (int64_t)TableRva + RelOffset;
    if (TargetSigned <= 0 || (uint64_t)TargetSigned >= ModuleSize) {
        return false;
    }
    OutTargetRva = (uint64_t)TargetSigned;
    OutStackArgCount = (uint8_t)(RawEntry & 0x0F);
    return true;
}

static const char* LookupNtoskrnlSsdtName(const UnicornEmu::SysModInfo& Mod, uint64_t Rva) {
    static std::mutex SsdtMu;
    static bool SsdtInitialized = false;
    static std::unordered_map<uint64_t, std::string> SsdtRvaToName;

    std::lock_guard<std::mutex> Lk(SsdtMu);
    if (!SsdtInitialized) {
        SsdtInitialized = true;
        HMODULE hNtdll = GetModuleHandleA("ntdll.dll");
        if (!hNtdll) hNtdll = LoadLibraryA("ntdll.dll");
        if (hNtdll && Mod.Pe && Mod.Pe->GetMappedImageBase()) {
            const uint8_t* Nd = (const uint8_t*)hNtdll;
            auto Dos = (const IMAGE_DOS_HEADER*)Nd;
            if (Dos->e_magic == IMAGE_DOS_SIGNATURE) {
                auto Nt = (const IMAGE_NT_HEADERS64*)(Nd + Dos->e_lfanew);
                if (Nt->Signature == IMAGE_NT_SIGNATURE) {
                    const auto& ExpDirDesc = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
                    if (ExpDirDesc.VirtualAddress && ExpDirDesc.Size) {
                        auto ExpDir = (const IMAGE_EXPORT_DIRECTORY*)(Nd + ExpDirDesc.VirtualAddress);
                        auto Names = (const uint32_t*)(Nd + ExpDir->AddressOfNames);
                        auto Ords = (const uint16_t*)(Nd + ExpDir->AddressOfNameOrdinals);
                        auto Funcs = (const uint32_t*)(Nd + ExpDir->AddressOfFunctions);

                        std::unordered_map<uint32_t, std::string> SidToName;
                        uint32_t SidClose = ~0u, SidOpenFile = ~0u, SidCreateFile = ~0u;
                        uint32_t MaxSid = 0;
                        for (DWORD I = 0; I < ExpDir->NumberOfNames; I++) {
                            const char* Name = (const char*)(Nd + Names[I]);
                            if (!Name || strncmp(Name, "Nt", 2) != 0 || strncmp(Name, "Ntdll", 5) == 0)
                                continue;
                            uint16_t Ord = Ords[I];
                            if (Ord >= ExpDir->NumberOfFunctions) continue;
                            const uint8_t* Stub = Nd + Funcs[Ord];
                            if (Stub[0] == 0x4C && Stub[1] == 0x8B && Stub[2] == 0xD1 && Stub[3] == 0xB8) {
                                uint32_t Sid = *(const uint32_t*)(Stub + 4);
                                if (Sid < 1024) {
                                    SidToName[Sid] = Name;
                                    if (Sid > MaxSid) MaxSid = Sid;
                                    if (strcmp(Name, "NtClose") == 0) SidClose = Sid;
                                    else if (strcmp(Name, "NtOpenFile") == 0) SidOpenFile = Sid;
                                    else if (strcmp(Name, "NtCreateFile") == 0) SidCreateFile = Sid;
                                }
                            }
                        }

                        uint32_t RvaClose = (uint32_t)Mod.Pe->GetExport(std::string("NtClose"));
                        uint32_t RvaOpenFile = (uint32_t)Mod.Pe->GetExport(std::string("NtOpenFile"));
                        uint32_t RvaCreateFile = (uint32_t)Mod.Pe->GetExport(std::string("NtCreateFile"));
                        if (SidClose != ~0u && SidOpenFile != ~0u && SidCreateFile != ~0u &&
                            RvaClose && RvaOpenFile && RvaCreateFile &&
                            Mod.Size > (uint64_t)(MaxSid + 1) * 4) {
                            const uint8_t* Img = (const uint8_t*)Mod.Pe->GetMappedImageBase();
                            uint64_t Limit = Mod.Size - (uint64_t)(MaxSid + 1) * 4;
                            for (uint64_t Off = 0; Off <= Limit; Off += 4) {
                                const int32_t* Tbl = (const int32_t*)(Img + Off);
                                uint64_t TgtClose = 0, TgtOpen = 0, TgtCreate = 0;
                                uint8_t ArgsClose = 0, ArgsOpen = 0, ArgsCreate = 0;
                                if (DecodeX64SsdtEntry(Off, Tbl[SidClose], Mod.Size, TgtClose, ArgsClose) &&
                                    TgtClose == RvaClose &&
                                    DecodeX64SsdtEntry(Off, Tbl[SidOpenFile], Mod.Size, TgtOpen, ArgsOpen) &&
                                    TgtOpen == RvaOpenFile &&
                                    DecodeX64SsdtEntry(Off, Tbl[SidCreateFile], Mod.Size, TgtCreate, ArgsCreate) &&
                                    TgtCreate == RvaCreateFile) {
                                    for (const auto& KV : SidToName) {
                                        uint64_t FnRva = 0;
                                        uint8_t StackArgs = 0;
                                        if (DecodeX64SsdtEntry(Off, Tbl[KV.first], Mod.Size, FnRva, StackArgs)) {
                                            SsdtRvaToName.try_emplace(FnRva, KV.second);
                                        }
                                    }
                                    Logger::Log("{CYN}SysMod SSDT table resolved: {WHT}%zu {GRY}entries (table RVA=0x%llx){RESET}\n",
                                        SsdtRvaToName.size(), Off);
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    auto It = SsdtRvaToName.find(Rva);
    if (It != SsdtRvaToName.end()) {
        return It->second.c_str();
    }
    return nullptr;
}

struct HookCallResult {
    uint64_t RetVal;
    DWORD ExceptionCode;
    bool Crashed;
};

static HookCallResult CallHookSafe(void* Func, uint64_t Rcx, uint64_t Rdx, uint64_t R8, uint64_t R9, uint64_t* StackArgs, uint8_t KnownWidth = 0xFF) {
    HookCallResult Result = { 0, 0, false };
    using FnCall = uint64_t(__fastcall*)(...);
    auto Fn = (FnCall)Func;
    __try {
        Result.RetVal = Fn(
            Rcx, Rdx, R8, R9,
            StackArgs[0], StackArgs[1], StackArgs[2], StackArgs[3],
            StackArgs[4], StackArgs[5], StackArgs[6], StackArgs[7],
            StackArgs[8], StackArgs[9], StackArgs[10], StackArgs[11]
        );
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        Result.Crashed = true;
        Result.ExceptionCode = GetExceptionCode();
    }
    if (!Result.Crashed) {
        // Enforce x86-64 zero-extension on narrow/void C++ hook return types so upper bits of
        // host RAX (e.g. from UcPtr/ResolveEnginePteOverrideHostPtr before `mov al, 1; ret`)
        // never leak host ASLR addresses or corrupt 32/64-bit guest return comparisons.
        const uint8_t Width = (KnownWidth != 0xFF) ? KnownWidth : Provider::GetHookReturnWidth(Func);
        if (Width == 0) {
            Result.RetVal = 0;
        } else if (Width == 1) {
            Result.RetVal &= 0xFFULL;
        } else if (Width == 2) {
            Result.RetVal &= 0xFFFFULL;
        } else if (Width == 4) {
            Result.RetVal &= 0xFFFFFFFFULL;
        }
    }
    return Result;
}

void UnicornEmu::Hooks::OnSysModExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
        return;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    SysModFuncEntry LocalEntry;
    bool FoundInCache = false;
    {
        std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
        auto It = SysModFuncCache.find(Addr);
        if (It != SysModFuncCache.end()) {
            LocalEntry = It->second;
            FoundInCache = true;
        }
    }
    SysModFuncEntry* Entry = FoundInCache ? &LocalEntry : nullptr;

    if (!Entry) {
        {
            std::lock_guard<std::mutex> MissGuard(gSysModMissMu);
            if (gSysModMissCache.contains(Addr)) {
                return;
            }
        }
        std::string ResolvedExportName;
        for (auto& Mod : UnicornEmu::MappedSysMods) {
            if (Addr >= Mod.UcBase && Addr < Mod.UcBase + Mod.Size) {
                uint64_t Rva = Addr - Mod.UcBase;
                const char* ExportName = Mod.Pe->GetExport(Rva);
                if (!ExportName) {
                    const auto& AllExports = Mod.Pe->GetAllExports();
                    uint64_t BestRva = 0;
                    for (const auto& [ExpRva, ExpName] : AllExports) {
                        if (ExpRva <= Rva && ExpRva > BestRva) {
                            BestRva = ExpRva;
                            ResolvedExportName = ExpName;
                        }
                    }
                    if (BestRva && (Rva - BestRva) < 0x20) {
                        ExportName = ResolvedExportName.c_str();
                        Logger::Log("{GRY}SysMod fuzzy: {WHT}%s!%s {GRY}(exact=0x%llx export=0x%llx delta=%lld){RESET}\n",
                            Mod.Name.c_str(), ExportName, Rva, BestRva, Rva - BestRva);
                    }
                }
                if (!ExportName && !KevlarGlobal::OfflineMode) {
                    auto Sym = symparser::find_symbol(Mod.Pe->filename, Rva);
                    if (Sym && Sym->rva) {
                        ResolvedExportName = Sym->name;
                        ExportName = ResolvedExportName.c_str();
                        Logger::Log("{GRY}SysMod symbol: {WHT}%s!%s {GRY}(RVA=0x%llx){RESET}\n",
                            Mod.Name.c_str(), ExportName, Rva);
                    }
                }
                if (!ExportName && Mod.Pe) {
                    std::string ModLower = Mod.Name;
                    for (auto& Ch : ModLower) Ch = (char)tolower((unsigned char)Ch);
                    if (ModLower.find("ntoskrnl") != std::string::npos && Rva + 0x200 <= Mod.Size) {
                        const uint8_t* Fn = (const uint8_t*)Mod.Pe->GetMappedImageBase() + Rva;
                        bool HasPsEn = false;
                        for (size_t Off = 0; Off + 4 <= 0x180; Off++) {
                            if (Fn[Off] == 0x50 && Fn[Off + 1] == 0x73 && Fn[Off + 2] == 0x45 && Fn[Off + 3] == 0x6E) {
                                HasPsEn = true;
                                break;
                            }
                        }
                        if (HasPsEn) {
                            uint64_t PsProcRva = Mod.Pe->GetExport(std::string("PsProcessType"));
                            uint64_t PsThrRva = Mod.Pe->GetExport(std::string("PsThreadType"));
                            for (size_t Off = 0; Off + 6 <= 0x200; Off++) {
                                if (Fn[Off] == 0x8B && (Fn[Off + 1] & 0xC7) == 0x05) {
                                    int32_t Disp32 = *(const int32_t*)(Fn + Off + 2);
                                    uint64_t TargetRva = (uint64_t)((int64_t)Rva + (int64_t)Off + 6 + (int64_t)Disp32);
                                    if (PsProcRva && TargetRva == PsProcRva) {
                                        ExportName = "NtGetNextProcess";
                                        break;
                                    }
                                    if (PsThrRva && TargetRva == PsThrRva) {
                                        ExportName = "NtGetNextThread";
                                        break;
                                    }
                                }
                            }
                            if (ExportName) {
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 0x50 <= Mod.Size) {
                            static const uint8_t NtAllocVmExSig[28] = {
                                0x48, 0x83, 0xEC, 0x68,
                                0x65, 0x48, 0x8B, 0x04, 0x25, 0x88, 0x01, 0x00, 0x00,
                                0x44, 0x0F, 0xB6, 0x90, 0x32, 0x02, 0x00, 0x00,
                                0x33, 0xC0,
                                0x48, 0x89, 0x44, 0x24, 0x50
                            };
                            if (memcmp(Fn, NtAllocVmExSig, sizeof(NtAllocVmExSig)) == 0) {
                                ExportName = "NtAllocateVirtualMemoryEx";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName) {
                            static const uint8_t NtOpenKeyExSig[36] = {
                                0x48, 0x89, 0x5C, 0x24, 0x08,
                                0x55,
                                0x48, 0x8B, 0xEC,
                                0x48, 0x83, 0xEC, 0x70,
                                0x33, 0xC0,
                                0x0F, 0x57, 0xC0,
                                0x4C, 0x8B, 0xD1,
                                0x48, 0x89, 0x45, 0xC0,
                                0x48, 0x8D, 0x4D, 0xB0,
                                0x89, 0x45, 0xCC,
                                0x0F, 0x11, 0x45, 0xB0
                            };
                            static const uint8_t NtFlushKeySig[35] = {
                                0x48, 0x8B, 0xC4,
                                0x48, 0x89, 0x58, 0x10,
                                0x48, 0x89, 0x70, 0x18,
                                0x48, 0x89, 0x78, 0x20,
                                0x55, 0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                                0x48, 0x8D, 0x68, 0xA8,
                                0x48, 0x81, 0xEC, 0x30, 0x01, 0x00, 0x00
                            };
                            const uint8_t* ImgBase = (const uint8_t*)Mod.Pe->GetMappedImageBase();
                            if (Rva + sizeof(NtOpenKeyExSig) <= Mod.Size &&
                                memcmp(Fn, NtOpenKeyExSig, sizeof(NtOpenKeyExSig)) == 0) {
                                ExportName = "NtOpenKeyEx";
                            } else if (Rva + 17 <= Mod.Size &&
                                Fn[0] == 0x48 && Fn[1] == 0x83 && Fn[2] == 0xEC && Fn[3] == 0x28 &&
                                Fn[4] == 0x45 && Fn[5] == 0x33 && Fn[6] == 0xC9 && Fn[7] == 0xE8 &&
                                Fn[12] == 0x48 && Fn[13] == 0x83 && Fn[14] == 0xC4 && Fn[15] == 0x28 &&
                                Fn[16] == 0xC3) {
                                int64_t TargetSigned = (int64_t)Rva + 12 + (int64_t)(*(const int32_t*)(Fn + 8));
                                if (TargetSigned >= 0 && (uint64_t)TargetSigned + sizeof(NtOpenKeyExSig) <= Mod.Size &&
                                    memcmp(ImgBase + (uint64_t)TargetSigned, NtOpenKeyExSig, sizeof(NtOpenKeyExSig)) == 0) {
                                    ExportName = "NtOpenKey";
                                }
                            } else if (Rva + 0x200 <= Mod.Size &&
                                memcmp(Fn, NtFlushKeySig, sizeof(NtFlushKeySig)) == 0) {
                                for (size_t Off = 0x30; Off + 4 <= 0x200; Off++) {
                                    if (Fn[Off] == 0x4D && Fn[Off + 1] == 0x01 && Fn[Off + 2] == 0x00 && Fn[Off + 3] == 0xC0) {
                                        ExportName = "NtFlushKey";
                                        break;
                                    }
                                }
                            }
                            if (ExportName) {
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 32 <= Mod.Size) {
                            static const uint8_t MemsetSig[32] = {
                                0x48, 0x8B, 0xC1,
                                0x0F, 0xB6, 0xD2,
                                0x49, 0xB9, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01, 0x01,
                                0x49, 0x0F, 0xAF, 0xD1,
                                0x66, 0x48, 0x0F, 0x6E, 0xC2,
                                0x0F, 0x16, 0xC0,
                                0x49, 0x83, 0xF8, 0x40
                            };
                            if (memcmp(Fn, MemsetSig, sizeof(MemsetSig)) == 0) {
                                ExportName = "memset";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 22 <= Mod.Size) {
                            if (Fn[0] == 0x48 && Fn[1] == 0x3B && Fn[2] == 0x0D &&
                                Fn[7] == 0x75 && Fn[8] == 0x10 &&
                                Fn[9] == 0x48 && Fn[10] == 0xC1 && Fn[11] == 0xC1 && Fn[12] == 0x10 &&
                                Fn[13] == 0x66 && Fn[14] == 0xF7 && Fn[15] == 0xC1 && Fn[16] == 0xFF && Fn[17] == 0xFF &&
                                Fn[18] == 0x75 && Fn[19] == 0x01 && Fn[20] == 0xC3) {
                                ExportName = "__security_check_cookie";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName) {
                            static uint64_t CachedPspCreateThreadRva = 0;
                            if (CachedPspCreateThreadRva == 0) {
                                CachedPspCreateThreadRva = ~0ULL;
                                uint64_t PsExRva = Mod.Pe->GetExport(std::string("PsCreateSystemThreadEx"));
                                if (PsExRva && PsExRva + 0x260 <= Mod.Size) {
                                    const uint8_t* Img = (const uint8_t*)Mod.Pe->GetMappedImageBase();
                                    for (size_t Off = 0x180; Off + 12 <= 0x260; Off++) {
                                        const uint8_t* P = Img + PsExRva + Off;
                                        if (P[0] == 0x48 && P[1] == 0x89 && P[2] == 0x5C && P[3] == 0x24 && P[4] == 0x20 && P[5] == 0xE8 &&
                                            P[10] == 0x8B && P[11] == 0xF8) {
                                            int32_t Disp32 = *(const int32_t*)(P + 6);
                                            int64_t TargetSigned = (int64_t)PsExRva + (int64_t)Off + 10 + (int64_t)Disp32;
                                            if (TargetSigned > 0 && (uint64_t)TargetSigned < Mod.Size) {
                                                CachedPspCreateThreadRva = (uint64_t)TargetSigned;
                                                break;
                                            }
                                        }
                                    }
                                }
                            }
                            if (CachedPspCreateThreadRva != ~0ULL && Rva == CachedPspCreateThreadRva) {
                                ExportName = "PspCreateThread";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName) {
                            static bool InternalNotifyRvasInit = false;
                            static uint64_t CachedMmVerifyCallbackRva = ~0ULL;
                            static uint64_t CachedPspSetThreadNotifyRva = ~0ULL;
                            static uint64_t CachedPspSetProcessNotifyRva = ~0ULL;
                            static uint64_t CachedCmpRegisterCallbackRva = ~0ULL;
                            static uint64_t CachedExAllocateCallBackRva = ~0ULL;
                            static uint64_t CachedExCompareExchangeCallBackRva = ~0ULL;
                            static uint64_t CachedPsEtwTraceNotifyRva = ~0ULL;
                            if (!InternalNotifyRvasInit) {
                                InternalNotifyRvasInit = true;
                                const uint8_t* Img = (const uint8_t*)Mod.Pe->GetMappedImageBase();
                                auto FindNthCallTarget = [&](const char* Exp, size_t MaxScan, int TargetOrdinal) -> uint64_t {
                                    uint64_t BaseRva = Mod.Pe->GetExport(std::string(Exp));
                                    if (!BaseRva || BaseRva >= Mod.Size) return ~0ULL;
                                    size_t Limit = (BaseRva + MaxScan <= Mod.Size) ? MaxScan : (size_t)(Mod.Size - BaseRva);
                                    size_t Off = 0;
                                    int Seen = 0;
                                    while (Off + 5 <= Limit) {
                                        ZydisDecodedInstruction Instr;
                                        ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
                                        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, Img + BaseRva + Off, Limit - Off, &Instr, Ops))) {
                                            Off++;
                                            continue;
                                        }
                                        if (Instr.mnemonic == ZYDIS_MNEMONIC_CALL && Instr.length == 5 && Img[BaseRva + Off] == 0xE8) {
                                            int32_t Disp = *(const int32_t*)(Img + BaseRva + Off + 1);
                                            int64_t Tgt = (int64_t)BaseRva + (int64_t)Off + 5 + (int64_t)Disp;
                                            if (Tgt > 0 && (uint64_t)Tgt < Mod.Size) {
                                                if (Seen == TargetOrdinal) return (uint64_t)Tgt;
                                                Seen++;
                                            }
                                        }
                                        Off += Instr.length;
                                    }
                                    return ~0ULL;
                                };
                                CachedMmVerifyCallbackRva = FindNthCallTarget("PsSetCreateThreadNotifyRoutineEx", 0x50, 0);
                                CachedPspSetThreadNotifyRva = FindNthCallTarget("PsSetCreateThreadNotifyRoutine", 0x20, 0);
                                CachedPspSetProcessNotifyRva = FindNthCallTarget("PsSetCreateProcessNotifyRoutineEx", 0x20, 0);
                                CachedCmpRegisterCallbackRva = FindNthCallTarget("CmRegisterCallback", 0x28, 0);
                                CachedExAllocateCallBackRva = FindNthCallTarget("PsSetLoadImageNotifyRoutineEx", 0x80, 0);
                                CachedExCompareExchangeCallBackRva = FindNthCallTarget("PsSetLoadImageNotifyRoutineEx", 0x80, 1);
                                CachedPsEtwTraceNotifyRva = FindNthCallTarget("PsSetLoadImageNotifyRoutineEx", 0x80, 2);
                            }
                            if (Rva == CachedMmVerifyCallbackRva) ExportName = "MmVerifyCallbackFunctionCheckFlags";
                            else if (Rva == CachedPspSetThreadNotifyRva) ExportName = "PspSetCreateThreadNotifyRoutine";
                            else if (Rva == CachedPspSetProcessNotifyRva) ExportName = "PspSetCreateProcessNotifyRoutine";
                            else if (Rva == CachedCmpRegisterCallbackRva) ExportName = "CmpRegisterCallbackInternal";
                            else if (Rva == CachedExAllocateCallBackRva) ExportName = "ExAllocateCallBack";
                            else if (Rva == CachedExCompareExchangeCallBackRva) ExportName = "ExCompareExchangeCallBack";
                            else if (Rva == CachedPsEtwTraceNotifyRva) ExportName = "PsEtwTraceNotifyRoutine";
                            if (ExportName) {
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 0x110 <= Mod.Size) {
                            static const uint8_t NtQueryFullAttrSig[22] = {
                                0x48, 0x89, 0x5C, 0x24, 0x18,
                                0x48, 0x89, 0x74, 0x24, 0x20,
                                0x57, 0x41, 0x56, 0x41, 0x57,
                                0x48, 0x81, 0xEC, 0x90, 0x02, 0x00, 0x00
                            };
                            if (memcmp(Fn, NtQueryFullAttrSig, sizeof(NtQueryFullAttrSig)) == 0) {
                                for (size_t Off = 0x80; Off + 4 <= 0x110; Off++) {
                                    if (Fn[Off] == 0x08 && Fn[Off + 1] == 0x00 && Fn[Off + 2] == 0xE0 && Fn[Off + 3] == 0x00) {
                                        ExportName = "NtQueryFullAttributesFile";
                                        Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                            ExportName, Rva);
                                        break;
                                    }
                                }
                            }
                        }
                        if (!ExportName && Rva + 40 <= Mod.Size) {
                            static const uint8_t NtQueryValueKeySigHead[22] = {
                                0x40, 0x53, 0x56, 0x57, 0x41, 0x54, 0x41, 0x55,
                                0x41, 0x56, 0x41, 0x57, 0x48, 0x81, 0xEC, 0x50,
                                0x02, 0x00, 0x00, 0x48, 0x8B, 0x05
                            };
                            static const uint8_t NtQueryValueKeySigTail[14] = {
                                0x48, 0x33, 0xC4, 0x48, 0x89, 0x84, 0x24, 0x40,
                                0x02, 0x00, 0x00, 0x4D, 0x8B, 0xF1
                            };
                            if (memcmp(Fn, NtQueryValueKeySigHead, sizeof(NtQueryValueKeySigHead)) == 0 &&
                                memcmp(Fn + 26, NtQueryValueKeySigTail, sizeof(NtQueryValueKeySigTail)) == 0) {
                                ExportName = "NtQueryValueKey";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 20 <= Mod.Size) {
                            static const uint8_t MmAllocIndHead[11] = {
                                0x48, 0x83, 0xEC, 0x28, 0x45, 0x33, 0xC9,
                                0x45, 0x33, 0xC0, 0xE8
                            };
                            static const uint8_t MmAllocIndTail[5] = {
                                0x48, 0x83, 0xC4, 0x28, 0xC3
                            };
                            if (memcmp(Fn, MmAllocIndHead, sizeof(MmAllocIndHead)) == 0 &&
                                memcmp(Fn + 15, MmAllocIndTail, sizeof(MmAllocIndTail)) == 0) {
                                int32_t Rel = 0;
                                memcpy(&Rel, Fn + 11, sizeof(Rel));
                                const int64_t CalleeRvaSigned = (int64_t)(Rva + 15) + (int64_t)Rel;
                                if (CalleeRvaSigned >= 0 && (uint64_t)CalleeRvaSigned + 64 <= Mod.Size) {
                                    const uint8_t* CalleeFn = (const uint8_t*)Mod.Pe->GetMappedImageBase() + (uint64_t)CalleeRvaSigned;
                                    static const uint8_t TestRcxPage[7] = {
                                        0x48, 0xF7, 0xC1, 0xFF, 0x0F, 0x00, 0x00
                                    };
                                    for (size_t Off = 0; Off + sizeof(TestRcxPage) <= 64; Off++) {
                                        if (memcmp(CalleeFn + Off, TestRcxPage, sizeof(TestRcxPage)) == 0) {
                                            ExportName = "MmAllocateIndependentPages";
                                            Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                                ExportName, Rva);
                                            break;
                                        }
                                    }
                                }
                            }
                        }
                        if (!ExportName && Rva + 32 <= Mod.Size) {
                            static const uint8_t MmAllocIndExSig[32] = {
                                0x44, 0x89, 0x4C, 0x24, 0x20,
                                0x4C, 0x89, 0x44, 0x24, 0x18,
                                0x53, 0x55, 0x57,
                                0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                                0x48, 0x83, 0xEC, 0x60,
                                0x48, 0xF7, 0xC1, 0xFF, 0x0F, 0x00, 0x00
                            };
                            if (memcmp(Fn, MmAllocIndExSig, sizeof(MmAllocIndExSig)) == 0) {
                                ExportName = "MmAllocateIndependentPagesEx";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 0x50 <= Mod.Size) {
                            static const uint8_t MmFreeIndHead[23] = {
                                0x48, 0x89, 0x5C, 0x24, 0x20,
                                0x55, 0x56, 0x57,
                                0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57,
                                0x48, 0x8B, 0xEC,
                                0x48, 0x83, 0xEC, 0x60
                            };
                            static const uint8_t TestRdxPage[7] = {
                                0x48, 0xF7, 0xC2, 0xFF, 0x0F, 0x00, 0x00
                            };
                            static const uint8_t PteMaskImm[10] = {
                                0x48, 0xB8, 0xF8, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x00
                            };
                            if (memcmp(Fn, MmFreeIndHead, sizeof(MmFreeIndHead)) == 0) {
                                bool HasTestRdx = false;
                                bool HasPteMask = false;
                                for (size_t Off = 0; Off + sizeof(TestRdxPage) <= 0x50; Off++) {
                                    if (memcmp(Fn + Off, TestRdxPage, sizeof(TestRdxPage)) == 0)
                                        HasTestRdx = true;
                                }
                                for (size_t Off = 0; Off + sizeof(PteMaskImm) <= 0x50; Off++) {
                                    if (memcmp(Fn + Off, PteMaskImm, sizeof(PteMaskImm)) == 0)
                                        HasPteMask = true;
                                }
                                if (HasTestRdx && HasPteMask) {
                                    ExportName = "MmFreeIndependentPages";
                                    Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                        ExportName, Rva);
                                }
                            }
                        }
                        if (!ExportName && Rva + 0x40 <= Mod.Size) {
                            static const uint8_t MmSetProtHead[25] = {
                                0x48, 0x89, 0x5C, 0x24, 0x08, 0x48, 0x89, 0x74, 0x24, 0x10,
                                0x57, 0x48, 0x83, 0xEC, 0x20, 0x41, 0x8B, 0xF8,
                                0x48, 0x8B, 0xF2, 0x48, 0x8B, 0xD9, 0xE8
                            };
                            static const uint8_t MmSetProtMid[7] = {
                                0x85, 0xC0, 0x75, 0x39, 0x8B, 0xCF, 0xE8
                            };
                            static const uint8_t MmSetProtChk[17] = {
                                0x83, 0xF8, 0x07, 0x77, 0x2D, 0x8B, 0xD0, 0x83, 0xE2, 0x05,
                                0x80, 0xFA, 0x05, 0x74, 0x23, 0xA8, 0x02
                            };
                            if (memcmp(Fn, MmSetProtHead, sizeof(MmSetProtHead)) == 0 &&
                                memcmp(Fn + 0x1D, MmSetProtMid, sizeof(MmSetProtMid)) == 0 &&
                                memcmp(Fn + 0x28, MmSetProtChk, sizeof(MmSetProtChk)) == 0) {
                                ExportName = "MmSetPageProtection";
                                Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                        if (!ExportName && Rva + 0x20 <= Mod.Size) {
                            // ntoskrnl!KdCopyDataBlock:
                            //   cmp byte ptr [rip+KdpDataBlockEncoded], 0
                            //   lea rdx, [rip+KdDebuggerDataBlock]
                            //   mov r8, rcx
                            //   je +disp8
                            //   mov r9d, qwordCount
                            if (Fn[0] == 0x80 && Fn[1] == 0x3D && Fn[6] == 0x00 &&
                                Fn[7] == 0x48 && Fn[8] == 0x8D && Fn[9] == 0x15 &&
                                Fn[14] == 0x4C && Fn[15] == 0x8B && Fn[16] == 0xC1 &&
                                Fn[17] == 0x74 && Fn[19] == 0x41 && Fn[20] == 0xB9) {
                                int32_t Disp = 0;
                                uint32_t Qwords = 0;
                                memcpy(&Disp, Fn + 10, sizeof(Disp));
                                memcpy(&Qwords, Fn + 21, sizeof(Qwords));
                                const int64_t KdbgRvaSigned = (int64_t)Rva + 14 + Disp;
                                const uint32_t KdbgSize = Qwords * 8u;
                                if (KdbgRvaSigned >= 0 && KdbgSize >= 0x300u && KdbgSize <= 0x1000u &&
                                    (uint64_t)KdbgRvaSigned + KdbgSize <= Mod.Size) {
                                    uint8_t* KdbgHost = (uint8_t*)UnicornMem::UcToHost(Mod.UcBase + (uint64_t)KdbgRvaSigned);
                                    if (KdbgHost && *(uint32_t*)(KdbgHost + 0x10) == 0u) {
                                        *(uint32_t*)(KdbgHost + 0x10) = 0x4742444Bu; // 'KDBG'
                                        *(uint32_t*)(KdbgHost + 0x14) = KdbgSize;
                                        *(uint64_t*)(KdbgHost + 0x18) = Mod.UcBase;
                                    }
                                    KeSetNtoskrnlKdbgBlock(Mod.UcBase + (uint64_t)KdbgRvaSigned, KdbgSize);
                                    ExportName = "KdCopyDataBlock";
                                    Logger::Log("{CYN}SysMod sig-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx kdbg=0x%llx size=0x%x){RESET}\n",
                                        ExportName, Rva, (uint64_t)KdbgRvaSigned, KdbgSize);
                                }
                            }
                        }
                        if (!ExportName) {
                            ExportName = LookupNtoskrnlSsdtName(Mod, Rva);
                            if (ExportName) {
                                Logger::Log("{CYN}SysMod SSDT-match: {WHT}ntoskrnl.exe!%s {GRY}(RVA=0x%llx){RESET}\n",
                                    ExportName, Rva);
                            }
                        }
                    }
                }
                if (!ExportName) {
                    uint64_t Rsp = 0;
                    uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
                    uint64_t RetAddr = 0;
                    UcReadU64(Uc, Rsp, RetAddr);
                    bool CalledFromOutside = (RetAddr < Mod.UcBase || RetAddr >= Mod.UcBase + Mod.Size);
                    if (CalledFromOutside) {
                        Logger::Log("{YEL}SysMod exec: {WHT}%s!<unknown> {GRY}RVA=0x%llx caller=0x%llx {YEL}-> forcing RET 0{RESET}\n", Mod.Name.c_str(), Rva, RetAddr);
                        uint64_t Zero = 0;
                        uc_reg_write(Uc, UC_X86_REG_RAX, &Zero);
                        Rsp += 8;
                        uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
                        uc_reg_write(Uc, UC_X86_REG_RIP, &RetAddr);
                    } else {
                        std::lock_guard<std::mutex> MissGuard(gSysModMissMu);
                        if (gSysModMissCache.size() < 262144) gSysModMissCache.insert(Addr);
                    }
                    return;
                }
                LocalEntry.UcBase = Mod.UcBase;
                LocalEntry.Size = Mod.Size;
                LocalEntry.ModName = Mod.Name;
                LocalEntry.FuncName = ExportName;
                LocalEntry.HostFunc = nullptr;
                LocalEntry.IsPassthrough = false;
                LocalEntry.IsKnown = false;
                {
                    std::shared_lock<std::shared_mutex> Guard(Provider::ProviderLock);
                    if (Provider::function_providers.contains(LocalEntry.FuncName)) {
                        LocalEntry.HostFunc = Provider::function_providers[LocalEntry.FuncName];
                        LocalEntry.IsKnown = true;
                    } else if (Provider::passthrough_provider_cache.contains(LocalEntry.FuncName)) {
                        LocalEntry.HostFunc = Provider::passthrough_provider_cache[LocalEntry.FuncName];
                        LocalEntry.IsPassthrough = true;
                        LocalEntry.IsKnown = true;
                    }
                }
                if (!LocalEntry.HostFunc) {
                    bool AllowNtdllPassthrough = Provider::IsSafeNtdllPassthrough(ExportName);
                    auto NtdllAddr = AllowNtdllPassthrough
                        ? (PVOID)GetProcAddress(LoadLibraryA("ntdll.dll"), ExportName)
                        : nullptr;
                    if (NtdllAddr) {
                        LocalEntry.HostFunc = NtdllAddr;
                        LocalEntry.IsPassthrough = true;
                        LocalEntry.IsKnown = true;
                        {
                            std::unique_lock<std::shared_mutex> Guard(Provider::ProviderLock);
                            Provider::passthrough_provider_cache[LocalEntry.FuncName] = NtdllAddr;
                        }
                    }
                }
                {
                    std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
                    SysModFuncCache[Addr] = LocalEntry;
                }
                Entry = &LocalEntry;
                break;
            }
        }
    }

    if (!Entry) return;

    if (Entry->IsKnown && Entry->HostFunc) {
        if (Entry->IsPassthrough) {
            std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
            if (Provider::function_providers.contains(Entry->FuncName)) {
                Entry->HostFunc = Provider::function_providers[Entry->FuncName];
                Entry->IsPassthrough = false;
            }
        }
        if (DiagnosticHooksEnabled || Entry->FuncName.find("NtQuerySystemInformation") != std::string::npos)
            Logger::Log("{YEL}SysMod: {WHT}%s!%s {GRY}(0x%llx)%s{RESET}\n", Entry->ModName.c_str(), Entry->FuncName.c_str(), Addr,
                Entry->IsPassthrough ? " [PASSTHROUGH]" : " [custom]");
        uint64_t Rcx = 0, Rdx = 0, R8 = 0, R9 = 0, Rsp = 0;
        {
            static int RegIds[5] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP };
            void* RegVals[5] = { &Rcx, &Rdx, &R8, &R9, &Rsp };
            uc_reg_read_batch(Uc, RegIds, RegVals, 5);
        }
        uint64_t StackArgs[12] = { 0 };
        uint64_t CallerRip = 0;
        UcReadApiFrame(Uc, Rsp, CallerRip, StackArgs);
        LARGE_INTEGER HookEntryQpc;
        QueryPerformanceCounter(&HookEntryQpc);
        const int64_t EntryPauseTicks = GetTotalHostPauseQpcTicks();
        HookCallResult CallResult{};
        {
            GdbStub::ScopedHostCallback HostCb(Uc);
            CallResult = CallHookSafe(Entry->HostFunc, Rcx, Rdx, R8, R9, StackArgs);
        }
        LARGE_INTEGER HookExitQpc;
        QueryPerformanceCounter(&HookExitQpc);
        const int64_t PauseDelta = GetTotalHostPauseQpcTicks() - EntryPauseTicks;
        const int64_t NetHookTicks = (HookExitQpc.QuadPart - HookEntryQpc.QuadPart) - (PauseDelta > 0 ? PauseDelta : 0);
        if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
            UnicornEmu::HookTimeAccumulated.fetch_add(NetHookTicks, std::memory_order_acq_rel);
        }
        if (UnicornEmu::GetPendingSehResume().Active || SehDispatch::IsPendingFilterDispatch()) {
            return;
        }
        uint64_t RetVal = CallResult.RetVal;
        if (CallResult.Crashed) {
            Logger::Log("{RED}SYSMOD HOOK CRASH in '%s!%s'! Exception 0x%08x RCX=%llx RDX=%llx R8=%llx R9=%llx{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), CallResult.ExceptionCode, Rcx, Rdx, R8, R9);
            RetVal = 0xC0000005ULL;
        }
        uc_reg_write(Uc, UC_X86_REG_RAX, &RetVal);
        {
            uint64_t DrvCallerRva = (CallerRip >= DRIVER_BASE_UC && CallerRip < DRIVER_BASE_UC + 0x10000000ULL)
                ? (CallerRip - DRIVER_BASE_UC) : 0;
            KevlarTelemetry::RecordApi(Entry->FuncName.c_str(), DrvCallerRva, false);
        }
        if (RetVal >= 0x80000000ULL && RetVal <= 0xFFFFFFFFULL) {
            bool IsExpectedError = false;
            switch ((uint32_t)RetVal) {
            case 0x80000005:
            case 0x80000006:
            case 0x8000001A:
            case 0xC0000003:
            case 0xC0000004:
            case 0xC000000B:
            case 0xC0000023:
            case 0xC00000BB:
            case 0xC0000100:
            case 0xC0000141:
            case 0xC0000225:
            case 0xC0000034:
            case 0xC000007A:
            case 0xC0020017:
                IsExpectedError = true;
                break;
            }
            uint64_t DrvOffset = 0;
            const char* CallerTag = "unknown";
            if (CallerRip >= DRIVER_BASE_UC && CallerRip < DRIVER_BASE_UC + 0x10000000ULL) {
                DrvOffset = CallerRip - DRIVER_BASE_UC;
                CallerTag = "drv";
            } else {
                for (auto& M : MappedSysMods) {
                    if (CallerRip >= M.UcBase && CallerRip < M.UcBase + M.Size) {
                        DrvOffset = CallerRip - M.UcBase;
                        CallerTag = M.Name.c_str();
                        break;
                    }
                }
            }
            if (!IsExpectedError) {
                Logger::Log("{RED}SysMod ERROR: {WHT}%s!%s {RED}-> 0x%08x {GRY}caller=%s+0x%llx{RESET}\n",
                    Entry->ModName.c_str(), Entry->FuncName.c_str(), (uint32_t)RetVal, CallerTag, DrvOffset);
            }
        }
        if (DiagnosticHooksEnabled)
            Logger::Log("{YEL}SysMod: {WHT}%s!%s {GRN}-> {WHT}0x%llx {GRY}caller=0x%llx{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), RetVal, CallerRip);
        int SlotIdx = SysModRingIdx.fetch_add(1, std::memory_order_relaxed);
        auto& Rec = SysModRing[SlotIdx % SYSMOD_RING_SIZE];
        Rec.CallerRip = CallerRip;
        Rec.FuncAddr = Addr;
        Rec.RetVal = RetVal;
        strncpy(Rec.FuncName, Entry->FuncName.c_str(), sizeof(Rec.FuncName) - 1);
        Rec.FuncName[sizeof(Rec.FuncName) - 1] = 0;
        Rsp += 8;
        uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
        uc_reg_write(Uc, UC_X86_REG_RIP, &CallerRip);
    } else {
        uint64_t Rsp = 0;
        uc_reg_read(Uc, UC_X86_REG_RSP, &Rsp);
        uint64_t RetAddr = 0;
        UcReadU64(Uc, Rsp, RetAddr);
        bool CalledFromOutside = (RetAddr < Entry->UcBase || RetAddr >= Entry->UcBase + Entry->Size);
        if (CalledFromOutside) {
            uint64_t DrvCallerRva = (RetAddr >= DRIVER_BASE_UC && RetAddr < DRIVER_BASE_UC + 0x10000000ULL)
                ? (RetAddr - DRIVER_BASE_UC) : 0;
            if (Entry->FuncName == "ExRaiseStatus") {
                uint64_t Rcx = 0;
                uc_reg_read(Uc, UC_X86_REG_RCX, &Rcx);
                uint32_t ExCode = (uint32_t)Rcx;
                KevlarTelemetry::RecordApi("ExRaiseStatus", DrvCallerRva, false);
                Rsp += 8;
                uint64_t ScopeRip = (RetAddr > 0) ? (RetAddr - 1) : RetAddr;
                uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
                uc_reg_write(Uc, UC_X86_REG_RIP, &ScopeRip);
                Logger::Log("{MAG}SysMod: {WHT}%s!ExRaiseStatus(0x%08x) {GRY}caller=0x%llx -> SEH dispatch{RESET}\n",
                    Entry->ModName.c_str(), ExCode, RetAddr);
                if (SehDispatch::DispatchException(Uc, ExCode, 0)) {
                    uint64_t TargetRip = 0;
                    uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
                    UnicornEmu::GetPendingSehResume().Active = true;
                    UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            KevlarTelemetry::RecordApi(Entry->FuncName.c_str(), DrvCallerRva, true);
            Logger::Log("{RED}SysMod UNHANDLED: {WHT}%s!%s {GRY}(0x%llx) {RED}-> forcing RET 0{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), Addr);
            uint64_t Zero = 0;
            uc_reg_write(Uc, UC_X86_REG_RAX, &Zero);
            Rsp += 8;
            uc_reg_write(Uc, UC_X86_REG_RSP, &Rsp);
            uc_reg_write(Uc, UC_X86_REG_RIP, &RetAddr);
        } else {
            Logger::Log("{YEL}SysMod internal: {WHT}%s!%s {GRY}(0x%llx) {YEL}-> letting execute{RESET}\n",
                Entry->ModName.c_str(), Entry->FuncName.c_str(), Addr);
        }
    }
}

void UnicornEmu::Hooks::OnSentinelExec(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    if (Addr == SENTINEL_RET_ADDR) {
        uc_emu_stop(Uc);
        return;
    }
    if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
        return;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    const StubEntry* EntryPtr = UnicornEmu::LookupSentinelSlot(Addr);
    StubEntry EntryCopy;
    if (!EntryPtr) {
        std::shared_lock<std::shared_mutex> Guard(UnicornEmu::EngineLock);
        auto It = UnicornEmu::SentinelMap.find(Addr);
        if (It == UnicornEmu::SentinelMap.end()) {
            uint64_t AlignedAddr = Addr & ~0xFULL;
            It = UnicornEmu::SentinelMap.find(AlignedAddr);
            if (It == UnicornEmu::SentinelMap.end()) {
                return;
            }
        }
        EntryCopy = It->second;
        EntryPtr = &EntryCopy;
    }
    const StubEntry& Entry = *EntryPtr;
    LARGE_INTEGER HookEntryQpc;
    QueryPerformanceCounter(&HookEntryQpc);
    const int64_t EntryPauseTicks = GetTotalHostPauseQpcTicks();
    uint64_t Rcx = 0, Rdx = 0, R8 = 0, R9 = 0, Rsp = 0, Rax = 0;
    {
        static int RegIds[6] = { UC_X86_REG_RCX, UC_X86_REG_RDX, UC_X86_REG_R8, UC_X86_REG_R9, UC_X86_REG_RSP, UC_X86_REG_RAX };
        void* RegVals[6] = { &Rcx, &Rdx, &R8, &R9, &Rsp, &Rax };
        uc_reg_read_batch(Uc, RegIds, RegVals, 6);
    }
    uint64_t RetRip = 0;
    uint64_t StackArgs[12] = { 0 };
    UcReadApiFrame(Uc, Rsp, RetRip, StackArgs);
    static thread_local char HookRing[16][64] = {};
    static thread_local int HookRingIdx = 0;
    static thread_local const char* LastHookName = nullptr;
    if (DiagnosticHooksEnabled)
        Logger::Log("{YEL}>> {WHT}%s {GRY}(RCX=%llx RDX=%llx R8=%llx R9=%llx) caller=0x%llx{RESET}\n",
            Entry.Name.c_str(), Rcx, Rdx, R8, R9, RetRip);

    strncpy_s(HookRing[HookRingIdx % 16], 64, Entry.Name.c_str(), _TRUNCATE);
    HookRingIdx++;
    LastHookName = Entry.Name.c_str();
    {
        uint64_t CallerRva = (RetRip >= DRIVER_BASE_UC && RetRip < DRIVER_BASE_UC + 0x10000000ULL) ? (RetRip - DRIVER_BASE_UC) : 0;
        KevlarTelemetry::RecordApi(Entry.Name.c_str(), CallerRva, Entry.IsUnimplStub);
    }

    if (Entry.IsChkstk) {
        uint64_t StackFloorUc = STACK_BASE_UC;
        uint64_t StackTopUc = STACK_BASE_UC + STACK_SIZE_UC;
        uint64_t GsBase = 0;
        if (uc_reg_read(Uc, UC_X86_REG_GS_BASE, &GsBase) == UC_ERR_OK && GsBase != 0) {
            uint64_t TibBase = 0, TibLimit = 0;
            if (UcReadU64(Uc, GsBase + 0x08ULL, TibBase) &&
                UcReadU64(Uc, GsBase + 0x10ULL, TibLimit) &&
                TibBase > TibLimit) {
                StackTopUc = TibBase;
                StackFloorUc = TibLimit;
            }
        }
        uint64_t DownwardSpace = (Rsp >= StackFloorUc) ? (Rsp - StackFloorUc) : 0;
        const bool Underflow = (Rax > Rsp);
        uint64_t FutureRsp = Underflow ? 0 : (Rsp - Rax);
        std::string ReturnDisasm = UnicornEmu::DisassembleAt(Uc, RetRip);

        Logger::Log("{MAG}[CHKSTK] probeSize(RAX)=0x%llx currentRsp=0x%llx futureRsp=0x%llx stackBase=0x%llx stackTop=0x%llx downwardSpace=0x%llx return=0x%llx{RESET}\n",
            Rax, Rsp, FutureRsp, StackFloorUc, StackTopUc, DownwardSpace, RetRip);
        Logger::Log("{MAG}[CHKSTK] return instruction: %s{RESET}\n", ReturnDisasm.c_str());

        for (int I = 0; I < 6; I++) {
            uint64_t StackVal = 0;
            uc_mem_read(Uc, Rsp + I * 8, &StackVal, 8);
            Logger::Log("{MAG}[CHKSTK] [RSP+0x%02x] = 0x%016llx{RESET}\n", I * 8, StackVal);
        }

        if (Underflow || FutureRsp < StackFloorUc) {
            Logger::Log("{RED}[CHKSTK] probe exceeds emulated stack reserve: futureRsp=0x%llx stackBase=0x%llx underflow=%d{RESET}\n",
                FutureRsp, StackFloorUc, Underflow ? 1 : 0);
        }

        uc_reg_write(Uc, UC_X86_REG_RAX, &Rax);
        return;
    }
    if (Entry.LogCallstack) {
        Logger::Log("{RED}[CALLSTACK @ %s] Walking stack from RSP=0x%llx:{RESET}\n", Entry.Name.c_str(), Rsp);
        for (uint64_t Scan = Rsp; Scan < Rsp + 0x200 && Scan < STACK_BASE_UC + STACK_SIZE_UC; Scan += 8) {
            uint64_t Val = 0;
            UcReadU64(Uc, Scan, Val);
            if (Val == 0) continue;
            bool InDriver = (Val >= DRIVER_BASE_UC && Val < DRIVER_BASE_UC + 0x10000000ULL);
            if (InDriver) {
                uint64_t Rva = Val - DRIVER_BASE_UC;
                Logger::Log("{GRY}  [SP+0x%llx] 0x%llx (drv+0x%llx){RESET}\n", Scan - Rsp, Val, Rva);
            }
        }
    }
    HookCallResult CallResult{};
    {
        GdbStub::ScopedHostCallback HostCb(Uc);
        CallResult = CallHookSafe(Entry.HostFunc, Rcx, Rdx, R8, R9, StackArgs, Entry.ReturnWidth);
    }
    if (UnicornEmu::GetPendingSehResume().Active || SehDispatch::IsPendingFilterDispatch()) {
        LARGE_INTEGER HookExitQpc;
        QueryPerformanceCounter(&HookExitQpc);
        const int64_t PauseDelta = GetTotalHostPauseQpcTicks() - EntryPauseTicks;
        const int64_t NetHookTicks = (HookExitQpc.QuadPart - HookEntryQpc.QuadPart) - (PauseDelta > 0 ? PauseDelta : 0);
        if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
            UnicornEmu::HookTimeAccumulated.fetch_add(NetHookTicks, std::memory_order_acq_rel);
        }
        return;
    }
    uint64_t RetVal = CallResult.RetVal;
    if ((RetVal & 0xFFFFFFFF) == 0xC0000034) {
        Logger::Log("{RED}[TRACE-0x34] %s returned STATUS_OBJECT_NAME_NOT_FOUND! caller=drv+0x%llx RCX=%llx RDX=%llx R8=%llx R9=%llx{RESET}\n",
            Entry.Name.c_str(), RetRip - DRIVER_BASE_UC, Rcx, Rdx, R8, R9);
        for (uint64_t Scan = Rsp; Scan < Rsp + 0x100 && Scan < STACK_BASE_UC + STACK_SIZE_UC; Scan += 8) {
            uint64_t Val = 0;
            UcReadU64(Uc, Scan, Val);
            if (Val == 0) continue;
            bool InDriver = (Val >= DRIVER_BASE_UC && Val < DRIVER_BASE_UC + 0x10000000ULL);
            if (InDriver) {
                uint64_t Rva = Val - DRIVER_BASE_UC;
                Logger::Log("{RED}  [SP+0x%llx] drv+0x%llx{RESET}\n", Scan - Rsp, Rva);
            }
        }
    }
    if (CallResult.Crashed) {
        Logger::Log("{RED}HOOK CRASH in '%s'! Exception 0x%08x RCX=%llx RDX=%llx{RESET}\n",
            Entry.Name.c_str(), CallResult.ExceptionCode, Rcx, Rdx);
        Logger::Log("{RED}Last 16 hooks:{RESET}\n");
        for (int I = (HookRingIdx > 16 ? HookRingIdx - 16 : 0); I < HookRingIdx; I++)
            Logger::Log("{RED}  [%d] %s{RESET}\n", I, HookRing[I % 16]);
        RetVal = 0xC0000005ULL;
        if (Entry.Name.find("KeBugCheck") != std::string::npos) {
            Logger::Log("{RED}KeBugCheck hook crashed — stopping emulation to prevent loop{RESET}\n");
            uc_emu_stop(Uc);
        }
    }
    uc_reg_write(Uc, UC_X86_REG_RAX, &RetVal);
    if (DiagnosticHooksEnabled)
        Logger::Log("{GRY}<< %s -> 0x%llx{RESET}\n", Entry.Name.c_str(), RetVal);
    LARGE_INTEGER HookExitQpc;
    QueryPerformanceCounter(&HookExitQpc);
    const int64_t PauseDelta = GetTotalHostPauseQpcTicks() - EntryPauseTicks;
    const int64_t NetHookTicks = (HookExitQpc.QuadPart - HookEntryQpc.QuadPart) - (PauseDelta > 0 ? PauseDelta : 0);
    if (Uc == UnicornEmu::PrimaryEngine && NetHookTicks > 0) {
        UnicornEmu::HookTimeAccumulated.fetch_add(NetHookTicks, std::memory_order_acq_rel);
    }
}
