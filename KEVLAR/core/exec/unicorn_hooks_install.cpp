#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "core/exec/timing_spoof.h"
#include <Logger/Logger.h>
#include "core/memory/unicorn_memory.h"
#include "core/memory/guest_page_tables.h"
#include "api/nt/nt_memory.h"
#include "api/ke/ke_apc.h"
#include "core/debug/gdb_stub.h"
#include "core/diagnostics/diag_center.h"
#include "core/coverage/edge_coverage.h"
#include "core/diagnostics/exec_trace.h"
#include "host/providers/provider.h"
#include "core/exec/instruction_emulator.h"
#include "core/exec/insn_emulator_internal.h"
#include "core/exec/sse2_fastpath.h"
#include "core/exception/seh_dispatch.h"
#include <PEMapper/pefile.h>
#include <unordered_set>

extern void OnRipRingTrace(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData);


void UnicornEmu::InstallWatchpoints(uc_engine* Uc) {
    uc_hook Hh;

    if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled) {
        static auto OnKernStructRead = [](uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
            (void)Type; (void)Value; (void)UserData;
            if (Addr >= DRIVER_OBJ_BASE_UC && Addr < DRIVER_OBJ_BASE_UC + 0x10000) return;
            static int KernStructLogCount = 0;
            KernStructLogCount++;
            if (KernStructLogCount <= 400) {
                uint64_t Rip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                uint64_t ReadVal = 0;
                if (Size <= 8) {
                    void* HostPtr = UnicornMem::UcToHost(Addr);
                    if (HostPtr) memcpy(&ReadVal, HostPtr, Size);
                }
                const char* StructTag = "KERN_STRUCT";
                uint64_t Offset = Addr;
                if (Addr >= KPCR_BASE_UC && Addr < KPRCB_BASE_UC) {
                    StructTag = "KPCR";
                    Offset = Addr - KPCR_BASE_UC;
                } else if (Addr >= KPRCB_BASE_UC && Addr < ETHREAD_BASE_UC) {
                    StructTag = "KPRCB";
                    Offset = Addr - KPRCB_BASE_UC;
                } else if (Addr >= ETHREAD_BASE_UC && Addr < EPROCESS_BASE_UC) {
                    StructTag = "ETHREAD";
                    Offset = Addr - ETHREAD_BASE_UC;
                } else if (Addr >= EPROCESS_BASE_UC && Addr < DRIVER_OBJ_BASE_UC) {
                    StructTag = "EPROCESS";
                    Offset = Addr - EPROCESS_BASE_UC;
                } else if (Addr >= REGISTRY_PATH_BASE_UC && Addr < REGISTRY_PATH_BASE_UC + 0x10000) {
                    StructTag = "REGPATH";
                    Offset = Addr - REGISTRY_PATH_BASE_UC;
                }
                Logger::Log("{GRY}[%s READ #%d] off=0x%llx addr=0x%llx size=%d val=0x%llx RIP=drv+0x%llx{RESET}\n",
                    StructTag, KernStructLogCount, Offset, Addr, Size, ReadVal, (Rip >= DRIVER_BASE_UC) ? (Rip - DRIVER_BASE_UC) : Rip);
            }
        };
        using KernReadFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
        static KernReadFn KernReadPtr = OnKernStructRead;
        uc_hook HhKern;
        uc_hook_add(Uc, &HhKern, UC_HOOK_MEM_READ, (void*)KernReadPtr, nullptr,
            KPCR_BASE_UC, REGISTRY_PATH_BASE_UC + 0x10000 - 1);

        static auto OnIdtGdtRead = [](uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
            (void)Type; (void)Value; (void)UserData;
            static int IdtGdtLogCount = 0;
            IdtGdtLogCount++;
            if (IdtGdtLogCount <= 120) {
                uint64_t Rip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                uint64_t ReadVal = 0;
                if (Size > 0 && Size <= 8) {
                    uc_mem_read(Uc, Addr, &ReadVal, (size_t)Size);
                }
                bool IsIdt = (Addr >= IDT_BASE_UC && Addr < IDT_BASE_UC + 0x1000);
                uint64_t Offset = IsIdt ? (Addr - IDT_BASE_UC) : (Addr - GDT_BASE_UC);
                Logger::Log("{CYN}[%s READ #%d] off=0x%llx addr=0x%llx size=%d val=0x%llx RIP=drv+0x%llx{RESET}\n",
                    IsIdt ? "IDT" : "GDT", IdtGdtLogCount, Offset, Addr, Size, ReadVal,
                    (Rip >= DRIVER_BASE_UC) ? (Rip - DRIVER_BASE_UC) : Rip);
            }
        };
        static KernReadFn IdtGdtReadPtr = OnIdtGdtRead;
        uc_hook HhIdt;
        if (uc_hook_add(Uc, &HhIdt, UC_HOOK_MEM_READ, (void*)IdtGdtReadPtr, nullptr,
                GDT_BASE_UC, IDT_BASE_UC + 0x1000 - 1) == UC_ERR_OK) {
            Logger::Log("{CYN}Watchpoint: GDT/IDT reads (0x%llx - 0x%llx){RESET}\n",
                GDT_BASE_UC, IDT_BASE_UC + 0x1000 - 1);
        }

        uc_err Err = uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ, (void*)Hooks::OnDrvObjRead, nullptr,
            DRIVER_OBJ_BASE_UC, DRIVER_OBJ_BASE_UC + 0x10000 - 1);
        if (Err == UC_ERR_OK) {
            Logger::Log("{CYN}Watchpoint: DRIVER_OBJECT reads (0x%llx - 0x%llx){RESET}\n",
                DRIVER_OBJ_BASE_UC, DRIVER_OBJ_BASE_UC + 0x10000 - 1);
        }

        uint64_t PoolStart = POOL_BASE_UC;
        uint64_t PoolEnd = UnicornMem::NextPoolAddr;
        if (PoolEnd > PoolStart) {
            Err = uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ, (void*)Hooks::OnModuleListRead, nullptr,
                PoolStart, PoolEnd - 1);
            if (Err == UC_ERR_OK) {
                Logger::Log("{CYN}Watchpoint: Pool/LDR reads (0x%llx - 0x%llx){RESET}\n", PoolStart, PoolEnd - 1);
            }
        }
    } else {
        Logger::Log("{YEL}FAST MODE: Skipping DRIVER_OBJECT and Pool/LDR read hooks{RESET}\n");
    }

    uc_err Err = uc_hook_add(Uc, &Hh, UC_HOOK_INSN, (void*)Hooks::OnRdtsc, nullptr, 1, 0, UC_X86_INS_RDTSC);
    if (Err == UC_ERR_OK) {
        Logger::Log("{GRN}RDTSC hook installed{RESET}\n");
    }

    uc_hook RdtscpHook;
    Err = uc_hook_add(Uc, &RdtscpHook, UC_HOOK_INSN, (void*)Hooks::OnRdtsc, (void*)(uintptr_t)1, 1, 0, UC_X86_INS_RDTSCP);
    if (Err == UC_ERR_OK) {
        Logger::Log("{GRN}RDTSCP hook installed{RESET}\n");
    }

    uc_hook RdmsrHook;
    UnicornEmu::RdmsrInsnHookSupported = false;
    UnicornEmu::WrmsrInsnHookSupported = false;
    UnicornEmu::MsrCodeInterceptEnabled = false;
    Err = uc_hook_add(Uc, &RdmsrHook, UC_HOOK_INSN, (void*)Hooks::OnRdmsr, nullptr, 1, 0, UC_X86_INS_RDMSR);
    if (Err == UC_ERR_OK) {
        UnicornEmu::RdmsrInsnHookSupported = true;
        Logger::Log("{GRN}RDMSR hook installed{RESET}\n");
    } else {
        Logger::Log("{YEL}RDMSR insn hook not supported (err=%s){RESET}\n", uc_strerror(Err));
    }

    uc_hook WrmsrHook;
    Err = uc_hook_add(Uc, &WrmsrHook, UC_HOOK_INSN, (void*)Hooks::OnWrmsr, nullptr, 1, 0, UC_X86_INS_WRMSR);
    if (Err == UC_ERR_OK) {
        UnicornEmu::WrmsrInsnHookSupported = true;
        Logger::Log("{GRN}WRMSR hook installed{RESET}\n");
    } else {
        Logger::Log("{YEL}WRMSR insn hook not supported (err=%s){RESET}\n", uc_strerror(Err));
    }

    if (!UnicornEmu::RdmsrInsnHookSupported || !UnicornEmu::WrmsrInsnHookSupported) {
        UnicornEmu::MsrCodeInterceptEnabled = true;
        Logger::Log("{GRN}Lazy per-site MSR interception enabled via OnBatchBlock (rdmsr=%d wrmsr=%d){RESET}\n",
            UnicornEmu::RdmsrInsnHookSupported ? 1 : 0,
            UnicornEmu::WrmsrInsnHookSupported ? 1 : 0);
    }

    if (DiagnosticHooksEnabled) {
        Logger::Log("{GRN}SSE alignment check enabled via lazy per-site TB discovery{RESET}\n");
    } else {
        Logger::Log("{YEL}FAST MODE: Skipping SSE alignment check hook{RESET}\n");
    }

    DrvObjReadCount = 0;
    ModListReadCount = 0;
    NtoskrnlReadCount = 0;
    KusdReadCount = 0;
    SysModReadCount = 0;

    for (auto& Mod : MappedSysMods) {
        std::string NameLower = Mod.Name;
        for (auto& C : NameLower) C = tolower(C);
        if (NameLower.find("ntoskrnl") != std::string::npos) {
            if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled) {
                Err = uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ, (void*)Hooks::OnNtoskrnlRead, nullptr,
                    Mod.UcBase, Mod.UcBase + Mod.Size - 1);
                if (Err == UC_ERR_OK) {
                    Logger::Log("{CYN}Watchpoint: ntoskrnl reads (0x%llx - 0x%llx){RESET}\n",
                        Mod.UcBase, Mod.UcBase + Mod.Size - 1);
                }
            } else {
                Logger::Log("{YEL}FAST MODE: Skipping ntoskrnl read hook (0x%llx - 0x%llx){RESET}\n",
                    Mod.UcBase, Mod.UcBase + Mod.Size - 1);
            }
        } else {
            if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled) {
                Err = uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ, (void*)Hooks::OnSysModRead, nullptr,
                    Mod.UcBase, Mod.UcBase + Mod.Size - 1);
                if (Err == UC_ERR_OK) {
                    Logger::Log("{CYN}Watchpoint: %s reads (0x%llx - 0x%llx){RESET}\n",
                        Mod.Name.c_str(), Mod.UcBase, Mod.UcBase + Mod.Size - 1);
                }
            }
        }
    }

    UpdateKusdTimeValues();
    bool KusdReadHookInstalled = false;
    if (DiagnosticHooksEnabled || ModuleReadLoggingEnabled) {
        uc_hook HhKusd;
        uc_err KusdHookErr = uc_hook_add(Uc, &HhKusd, UC_HOOK_MEM_READ, (void*)Hooks::OnKusdRead, nullptr,
            KUSD_BASE_UC, KUSD_BASE_UC + 0x1000 - 1);
        if (KusdHookErr == UC_ERR_OK) {
            KusdReadHookInstalled = true;
            uc_hook HhKusdUser;
            uc_hook_add(Uc, &HhKusdUser, UC_HOOK_MEM_READ, (void*)Hooks::OnKusdRead, nullptr,
                KUSD_USER_BASE_UC, KUSD_USER_BASE_UC + 0x1000 - 1);
            Logger::Log("{CYN}Watchpoint: KUSER_SHARED_DATA reads (0x%llx - 0x%llx){RESET}\n",
                KUSD_BASE_UC, KUSD_BASE_UC + 0x1000 - 1);
        } else {
            Logger::Log("{YEL}KUSER_SHARED_DATA hook failed: %s{RESET}\n", uc_strerror(KusdHookErr));
        }
    }
    Logger::Log("{GRN}KUSD time values: periodic heartbeat updates%s{RESET}\n",
        KusdReadHookInstalled ? " + read hook" : " (no read hook)");

    if (DiagnosticHooksEnabled || DIAG_IS_ENABLED()) {
        uc_hook HhHvPage;
        Err = uc_hook_add(Uc, &HhHvPage, UC_HOOK_MEM_READ, (void*)Hooks::OnHypervisorSharedPageRead, nullptr,
            HYPERVISOR_SHARED_PAGE_BASE_UC, HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000 - 1);
        if (Err == UC_ERR_OK) {
            Logger::Log("{CYN}Watchpoint: HypervisorSharedPage reads (0x%llx - 0x%llx){RESET}\n",
                HYPERVISOR_SHARED_PAGE_BASE_UC, HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000 - 1);
        } else {
            Logger::Log("{YEL}HypervisorSharedPage hook failed: %s{RESET}\n", uc_strerror(Err));
        }
    }

    if (DiagnosticHooksEnabled) {
        auto OnDriverSelfRead = [](uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void* UserData) {
            int CurSelf = DrvSelfReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
            uint64_t Rva = Addr - DRIVER_BASE_UC;

            if (Rva < 0x1000) {
                int CurHdr = DrvSelfHdrReadCount.fetch_add(1, std::memory_order_relaxed) + 1;
                if (CurHdr <= 30) {
                    uint64_t Rip = 0;
                    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                    uint64_t ReadVal = 0;
                    if (Size <= 8) {
                        void* HostPtr = UnicornMem::UcToHost(Addr);
                        if (HostPtr)
                            memcpy(&ReadVal, HostPtr, Size);
                    }
                    bool External = (Rip < DRIVER_BASE_UC || Rip >= DRIVER_BASE_UC + 0x10000000ULL);
                    if (!External) {
                        Logger::Log("{RED}[DRV SELF-READ HDR] RVA=0x%llx size=%d val=0x%llx drv+0x%llx{RESET}\n",
                            Rva, Size, ReadVal, Rip - DRIVER_BASE_UC);
                    }
                }
            }

            const uint64_t IatLo = KevlarGlobal::LayoutSpans.IatStartRva;
            const uint64_t IatHi = KevlarGlobal::LayoutSpans.IatEndRva;
            if (IatHi > IatLo && Rva >= IatLo && Rva < IatHi) {
                DrvSelfIatReadCount.fetch_add(1, std::memory_order_relaxed);
                static std::unordered_map<uint64_t, std::string> IatSlotNamesByRva;
                static std::once_flag IatSlotInitFlag;
                std::call_once(IatSlotInitFlag, []() {
                    uint8_t* DriverHostBase = (uint8_t*)UnicornMem::UcToHost(DRIVER_BASE_UC);
                    if (!DriverHostBase)
                        return;

                    auto Dos = (PIMAGE_DOS_HEADER)DriverHostBase;
                    if (Dos->e_magic != IMAGE_DOS_SIGNATURE)
                        return;

                    auto Nt = (PIMAGE_NT_HEADERS)(DriverHostBase + Dos->e_lfanew);
                    auto& ImportDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
                    if (!ImportDir.VirtualAddress || !ImportDir.Size)
                        return;

                    auto ImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(DriverHostBase + ImportDir.VirtualAddress);
                    for (; ImportDesc->Name; ImportDesc++) {
                        const char* DllName = (const char*)(DriverHostBase + ImportDesc->Name);
                        PIMAGE_THUNK_DATA OrigThunk = nullptr;
                        if (ImportDesc->OriginalFirstThunk)
                            OrigThunk = (PIMAGE_THUNK_DATA)(DriverHostBase + ImportDesc->OriginalFirstThunk);
                        else
                            OrigThunk = (PIMAGE_THUNK_DATA)(DriverHostBase + ImportDesc->FirstThunk);

                        uint64_t IatThunkRva = ImportDesc->FirstThunk;
                        for (; OrigThunk && OrigThunk->u1.AddressOfData; OrigThunk++, IatThunkRva += sizeof(IMAGE_THUNK_DATA)) {
                            std::string SlotName;
                            if (IMAGE_SNAP_BY_ORDINAL(OrigThunk->u1.Ordinal)) {
                                char Buf[256] = {};
                                sprintf_s(Buf, sizeof(Buf), "%s!#%u", DllName, (unsigned)IMAGE_ORDINAL(OrigThunk->u1.Ordinal));
                                SlotName = Buf;
                            } else {
                                auto ImportByName = (PIMAGE_IMPORT_BY_NAME)(DriverHostBase + (OrigThunk->u1.AddressOfData & 0x7FFFFFFF));
                                if (ImportByName && ImportByName->Name) {
                                    SlotName = std::string(DllName) + "!" + (const char*)ImportByName->Name;
                                }
                            }
                            if (!SlotName.empty())
                                IatSlotNamesByRva[IatThunkRva] = SlotName;
                        }
                    }
                });

                uint64_t Rip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
                uint64_t ReadVal = 0;
                if (Size <= 8) {
                    void* HostPtr = UnicornMem::UcToHost(Addr);
                    if (HostPtr)
                        memcpy(&ReadVal, HostPtr, Size);
                }

                const char* SlotName = "?";
                auto SlotIt = IatSlotNamesByRva.find(Rva);
                if (SlotIt != IatSlotNamesByRva.end()) {
                    SlotName = SlotIt->second.c_str();
                }

                std::string TargetName = "unknown";
                if (ReadVal != 0) {
                    bool FoundSentinel = false;
                    {
                        std::shared_lock<std::shared_mutex> EGuard(UnicornEmu::EngineLock);
                        auto SentinelIt = UnicornEmu::SentinelMap.find(ReadVal);
                        if (SentinelIt == UnicornEmu::SentinelMap.end()) {
                            SentinelIt = UnicornEmu::SentinelMap.find(ReadVal & ~0xFULL);
                        }
                        if (SentinelIt != UnicornEmu::SentinelMap.end()) {
                            TargetName = SentinelIt->second.Name;
                            FoundSentinel = true;
                        }
                    }
                    if (!FoundSentinel) {
                        std::lock_guard<std::mutex> Guard(UnicornEmu::SysModFuncCacheLock);
                        auto FuncIt = UnicornEmu::SysModFuncCache.find(ReadVal);
                        if (FuncIt != UnicornEmu::SysModFuncCache.end()) {
                            TargetName = FuncIt->second.ModName + "!" + FuncIt->second.FuncName;
                        }
                    }
                    if (TargetName == "unknown") {
                        if (ReadVal >= DRIVER_BASE_UC && ReadVal < DRIVER_BASE_UC + 0x10000000ULL) {
                            char Buf[64] = {};
                            sprintf_s(Buf, sizeof(Buf), "driver+0x%llx", ReadVal - DRIVER_BASE_UC);
                            TargetName = Buf;
                        } else {
                            for (auto& MapMod : UnicornEmu::MappedSysMods) {
                                if (ReadVal >= MapMod.UcBase && ReadVal < MapMod.UcBase + MapMod.Size) {
                                    char Buf[256] = {};
                                    sprintf_s(Buf, sizeof(Buf), "%s+0x%llx", MapMod.Name.c_str(), ReadVal - MapMod.UcBase);
                                    TargetName = Buf;
                                    break;
                                }
                            }
                        }
                    }
                }

                if (DrvSelfIatReadCount.load(std::memory_order_relaxed) <= 50) {
                    Logger::Log("{RED}[DRV IAT READ] RVA=0x%llx slot=%s size=%d val=0x%llx target=%s RIP=drv+0x%llx{RESET}\n",
                        Rva, SlotName, Size, ReadVal, TargetName.c_str(), Rip - DRIVER_BASE_UC);
                }
            }

            if (CurSelf % 100000 == 0) {
                Logger::Log("{CYN}[DRV SELF-READS] total=%d hdr=%d iat=%d{RESET}\n",
                    CurSelf,
                    DrvSelfHdrReadCount.load(std::memory_order_relaxed),
                    DrvSelfIatReadCount.load(std::memory_order_relaxed));
            }
        };

        using DrvSelfReadFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
        static DrvSelfReadFn DrvSelfReadPtr = OnDriverSelfRead;

        Err = uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ, (void*)DrvSelfReadPtr, nullptr,
            DRIVER_BASE_UC, DRIVER_BASE_UC + 0x1000 - 1);
        if (Err == UC_ERR_OK) {
            Logger::Log("{CYN}Watchpoint: Driver self-reads PE header (0x%llx - 0x%llx){RESET}\n",
                DRIVER_BASE_UC, DRIVER_BASE_UC + 0x1000 - 1);
        }
        const uint64_t SelfIatLo = KevlarGlobal::LayoutSpans.IatStartRva;
        const uint64_t SelfIatHi = KevlarGlobal::LayoutSpans.IatEndRva;
        if (SelfIatHi > SelfIatLo) {
            uc_hook HhIat;
            Err = uc_hook_add(Uc, &HhIat, UC_HOOK_MEM_READ, (void*)DrvSelfReadPtr, nullptr,
                DRIVER_BASE_UC + SelfIatLo, DRIVER_BASE_UC + SelfIatHi - 1);
            if (Err == UC_ERR_OK) {
                Logger::Log("{CYN}Watchpoint: Driver self-reads IAT (0x%llx - 0x%llx){RESET}\n",
                    DRIVER_BASE_UC + SelfIatLo, DRIVER_BASE_UC + SelfIatHi - 1);
            }
        }

        RipRingIdx = 0;
        RipRingTotal = 0;
        Logger::Log("{CYN}RIP ring trace enabled (block-level, last %d blocks){RESET}\n", RIP_RING_SIZE);

    } else {
        RipRingIdx = 0;
        RipRingTotal = 0;
        Logger::Log("{YEL}FAST MODE: Skipping driver self-read hook, RIP ring trace, sysmod read hooks{RESET}\n");
    }
    InstallBatchExecutionHooks(Uc);
    UnicornEmu::InstallDiagTraceAndWatchHooks(Uc);
    ExecTrace::InstallWatchRvaHooks(Uc, KevlarGlobal::WatchRvas);
    if (KevlarGlobal::HasStopRva) {
        ExecTrace::InstallStopRvaHook(Uc, KevlarGlobal::StopRva);
    }
}

