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

namespace {
std::mutex gCr8HookLock;
std::unordered_map<uc_engine*, std::unordered_set<uint64_t>> gInstalledCr8Sites;
std::unordered_map<uc_engine*, std::unordered_set<uint64_t>> gInstalledSseSites;
std::unordered_set<uc_engine*> gInstalledExecHookEngines;
std::atomic<uint64_t> gCr8ResetEpoch{ 0 };

const uint8_t* ResolveContiguousCodeSpan(
    uc_engine* Uc,
    uint64_t Addr,
    uint32_t Size,
    uint8_t* LocalBuf,
    size_t LocalCap,
    uint32_t& OutLen)
{
    OutLen = 0;
    if (!Addr || Size == 0) {
        return nullptr;
    }
    uint64_t AllocBase = 0;
    void* AllocHost = nullptr;
    uint64_t AllocSize = 0;
    if (UnicornMem::FindAllocation(Addr, AllocBase, AllocHost, AllocSize) &&
        AllocHost &&
        Addr >= AllocBase &&
        (uint64_t)Size <= (AllocBase + AllocSize - Addr) &&
        ((Addr & 0xFFFULL) + Size) <= 0x1000ULL) {
        OutLen = Size;
        return static_cast<const uint8_t*>(AllocHost) + (Addr - AllocBase);
    }
    if (!LocalBuf || LocalCap == 0) {
        return nullptr;
    }
    const uint32_t Want = (Size <= LocalCap) ? Size : (uint32_t)LocalCap;
    if (Uc && uc_mem_read(Uc, Addr, LocalBuf, Want) == UC_ERR_OK) {
        OutLen = Want;
        return LocalBuf;
    }
    const uint32_t PageRem = (uint32_t)(0x1000ULL - (Addr & 0xFFFULL));
    if (Uc && PageRem > 0 && PageRem < Want && uc_mem_read(Uc, Addr, LocalBuf, PageRem) == UC_ERR_OK) {
        OutLen = PageRem;
        return LocalBuf;
    }
    return nullptr;
}
}

bool IsInterceptedVexInsn(const ZydisDecodedInstruction& Instr, const ZydisDecodedOperand* Ops) {
    if (Instr.mnemonic == ZYDIS_MNEMONIC_VZEROUPPER ||
        Instr.mnemonic == ZYDIS_MNEMONIC_VZEROALL) {
        return true;
    }
    if (Instr.encoding != ZYDIS_INSTRUCTION_ENCODING_VEX || Instr.avx.vector_length != 128)
        return false;
    switch (Instr.mnemonic) {
    case ZYDIS_MNEMONIC_VAESENC:
    case ZYDIS_MNEMONIC_VAESENCLAST:
    case ZYDIS_MNEMONIC_VAESDEC:
    case ZYDIS_MNEMONIC_VAESDECLAST:
    case ZYDIS_MNEMONIC_VAESIMC:
    case ZYDIS_MNEMONIC_VAESKEYGENASSIST:
    case ZYDIS_MNEMONIC_VPCLMULQDQ:
    case ZYDIS_MNEMONIC_VPALIGNR:
    case ZYDIS_MNEMONIC_VPINSRB:
    case ZYDIS_MNEMONIC_VPINSRW:
    case ZYDIS_MNEMONIC_VPINSRD:
    case ZYDIS_MNEMONIC_VPINSRQ:
        return true;
    case ZYDIS_MNEMONIC_VMOVDQU:
    case ZYDIS_MNEMONIC_VMOVDQA:
    case ZYDIS_MNEMONIC_VMOVAPS:
    case ZYDIS_MNEMONIC_VMOVUPS:
        return (Instr.operand_count_visible >= 1 &&
                Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                IsXmmReg(Ops[0].reg.value));
    default:
        return false;
    }
}

namespace UnicornEmu {
void ClearCr8HookSitesForEngine(uc_engine* Uc) {
    InsnEmulator::ClearEngineXcr0(Uc);
    gCr8ResetEpoch.fetch_add(1, std::memory_order_release);
    std::lock_guard<std::mutex> G(gCr8HookLock);
    if (!Uc) {
        gInstalledCr8Sites.clear();
        gInstalledSseSites.clear();
        gInstalledExecHookEngines.clear();
    } else {
        gInstalledCr8Sites.erase(Uc);
        gInstalledSseSites.erase(Uc);
        gInstalledExecHookEngines.erase(Uc);
    }
}
}

static void OnPrivilegedSiteHook(uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
    (void)Size; (void)UserData;
    if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
        return;
    GuestPageTables::FlushPendingWriteThrough(Uc);
    uint8_t Raw[16] = {};
    uint32_t RawLen = 0;
    const uint8_t* CodePtr = ResolveContiguousCodeSpan(Uc, Addr, 16, Raw, sizeof(Raw), RawLen);
    if (!CodePtr || RawLen == 0) {
        return;
    }
    ZydisDecodedInstruction Instr;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, CodePtr, RawLen, &Instr, Ops)) || Instr.length == 0)
        return;
    if ((!UnicornEmu::RdmsrInsnHookSupported && Instr.mnemonic == ZYDIS_MNEMONIC_RDMSR) ||
        (!UnicornEmu::WrmsrInsnHookSupported && Instr.mnemonic == ZYDIS_MNEMONIC_WRMSR)) {
        const bool IsRead = (Instr.mnemonic == ZYDIS_MNEMONIC_RDMSR);
        if (IsRead) UnicornEmu::Hooks::OnRdmsr(Uc, nullptr);
        else UnicornEmu::Hooks::OnWrmsr(Uc, nullptr);
        if (UnicornEmu::GetPendingSehResume().Active || KevlarGlobal::StopRequested)
            return;
        uint64_t NextRip = Addr + Instr.length;
        uc_reg_write(Uc, UC_X86_REG_RIP, &NextRip);
        UnicornEmu::GetPendingSehResume() = { true, NextRip, false };
        uc_emu_stop(Uc);
        return;
    }
    if (Instr.mnemonic == ZYDIS_MNEMONIC_XGETBV ||
        Instr.mnemonic == ZYDIS_MNEMONIC_XSETBV ||
        Instr.mnemonic == ZYDIS_MNEMONIC_CLTS ||
        Instr.mnemonic == ZYDIS_MNEMONIC_INVD ||
        Instr.mnemonic == ZYDIS_MNEMONIC_WBINVD ||
        Instr.mnemonic == ZYDIS_MNEMONIC_INVLPG ||
        Instr.mnemonic == ZYDIS_MNEMONIC_RDPMC ||
        Instr.mnemonic == ZYDIS_MNEMONIC_INVPCID ||
        IsInterceptedVexInsn(Instr, Ops)) {
        InsnEmulator::GetPendingInsnFault() = {};
        if (InsnEmulator::TryEmulate(Uc, Addr)) {
            uint64_t NewRip = 0;
            uc_reg_read(Uc, UC_X86_REG_RIP, &NewRip);
            UnicornEmu::GetPendingSehResume().Active = true;
            UnicornEmu::GetPendingSehResume().TargetRip = NewRip;
            uc_emu_stop(Uc);
            return;
        }
        auto& InsnFault = InsnEmulator::GetPendingInsnFault();
        if (InsnFault.Active) {
            uint32_t Code = InsnFault.ExceptionCode;
            uint64_t FaultAddr = InsnFault.FaultAddress;
            uint64_t AccType = InsnFault.AccessType;
            InsnFault = {};
            uc_reg_write(Uc, UC_X86_REG_RIP, &Addr);
            if (SehDispatch::DispatchException(Uc, Code, FaultAddr, AccType)) {
                uint64_t TargetRip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
                UnicornEmu::GetPendingSehResume().Active = true;
                UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
                uc_emu_stop(Uc);
                return;
            }
            uc_emu_stop(Uc);
        }
        return;
    }
    if (Instr.mnemonic != ZYDIS_MNEMONIC_MOV)
        return;

    bool Handled = false;
    bool LoweredIrqlToZero = false;
    auto RequireCpl0OrGp = [&]() -> bool {
        uint16_t Cs = 0x10;
        uc_reg_read(Uc, UC_X86_REG_CS, &Cs);
        if ((Cs & 3u) != 0u) {
            uc_reg_write(Uc, UC_X86_REG_RIP, &Addr);
            if (SehDispatch::DispatchException(Uc, 0xC0000096u, 0ULL, 0ULL)) {
                uint64_t TargetRip = 0;
                uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
                UnicornEmu::GetPendingSehResume().Active = true;
                UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
            }
            uc_emu_stop(Uc);
            return false;
        }
        return true;
    };
    if (Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[0].reg.value == ZYDIS_REGISTER_CR8 &&
        Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        if (!RequireCpl0OrGp()) return;
        int SrcUc = ZydisRegToUcGpr(Ops[1].reg.value);
        if (SrcUc) {
            uint64_t Val = 0;
            uc_reg_read(Uc, SrcUc, &Val);
            if ((Val & ~0xFULL) != 0ULL) {
                uc_reg_write(Uc, UC_X86_REG_RIP, &Addr);
                if (SehDispatch::DispatchException(Uc, 0xC0000096u, 0ULL, 0ULL)) {
                    uint64_t TargetRip = 0;
                    uc_reg_read(Uc, UC_X86_REG_RIP, &TargetRip);
                    UnicornEmu::GetPendingSehResume().Active = true;
                    UnicornEmu::GetPendingSehResume().TargetRip = TargetRip;
                }
                uc_emu_stop(Uc);
                return;
            }
            uint8_t NewIrql = (uint8_t)(Val & 0xFu);
            UnicornEmu::SetEngineIrql(Uc, NewIrql);
            LoweredIrqlToZero = (NewIrql == 0u);
            Handled = true;
        }
    } else if (Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[1].reg.value == ZYDIS_REGISTER_CR8 &&
               Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        if (!RequireCpl0OrGp()) return;
        int DstUc = ZydisRegToUcGpr(Ops[0].reg.value);
        if (DstUc) {
            uint64_t Val = UnicornEmu::GetEngineIrql(Uc);
            uc_reg_write(Uc, DstUc, &Val);
            Handled = true;
        }
    } else if (Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[0].reg.value == ZYDIS_REGISTER_CR3 &&
               Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER) {
        if (!RequireCpl0OrGp()) return;
        int SrcUc = ZydisRegToUcGpr(Ops[1].reg.value);
        if (SrcUc) {
            uint64_t NewCr3 = 0;
            uc_reg_read(Uc, SrcUc, &NewCr3);
            GuestPageTables::InvalidateEngineSelfRefMappings(Uc, true);
            uc_reg_write(Uc, UC_X86_REG_CR3, &NewCr3);
            // Real x86-64 hardware does not update KPROCESS.DirectoryTableBase on MOV CR3, r64;
            // mirror it here so guest process metadata stays consistent with the active CR3.
            uint64_t CurProcUc = ProcessVmManager::GetCurrentProcessSpaceUc();
            if (!CurProcUc) CurProcUc = EPROCESS_BASE_UC;
            static_assert(offsetof(_KPROCESS, DirectoryTableBase) == 0x28, "_KPROCESS.DirectoryTableBase must be at +0x28");
            UnicornMem::WriteGuestBytes(Uc, CurProcUc + offsetof(_KPROCESS, DirectoryTableBase), &NewCr3, sizeof(NewCr3));
            GuestPageTables::EnsureHierarchyForProcess(NewCr3, CurProcUc);
            GuestPageTables::ApplyCr3OverridesToEngine(Uc);
            Handled = true;
        }
    }
    if (Handled) {
        uint64_t NextRip = Addr + Instr.length;
        uc_reg_write(Uc, UC_X86_REG_RIP, &NextRip);
        if (LoweredIrqlToZero && KeHasPendingKernelApcsFast()) {
            GdbStub::ScopedHostCallback HostCb(Uc);
            KeDeliverPendingApcsForCurrentThread();
        }
        UnicornEmu::GetPendingSehResume().Active = true;
        UnicornEmu::GetPendingSehResume().TargetRip = NextRip;
        uc_emu_stop(Uc);
    }
}

void UnicornEmu::ScanAndHookFastTcgPrivilegedSites(uc_engine* Uc, uint64_t ImageBase, uint64_t ImageSize) {
    if (!Uc || !ImageBase) return;
    std::vector<std::pair<uint64_t, uint64_t>> ExecRanges;
    uint8_t Hdr[0x1000] = {};
    if (uc_mem_read(Uc, ImageBase, Hdr, sizeof(Hdr)) == UC_ERR_OK &&
        Hdr[0] == 'M' && Hdr[1] == 'Z') {
        uint32_t PeOff = 0;
        memcpy(&PeOff, Hdr + 0x3C, 4);
        if (PeOff + 0x18 + 0x70 <= sizeof(Hdr) &&
            memcmp(Hdr + PeOff, "PE\0\0", 4) == 0) {
            uint16_t NumSecs = 0, OptSz = 0;
            memcpy(&NumSecs, Hdr + PeOff + 6, 2);
            memcpy(&OptSz, Hdr + PeOff + 20, 2);
            if (ImageSize == 0 && PeOff + 0x18 + 0x38 + 4 <= sizeof(Hdr)) {
                uint32_t SizeOfImg = 0;
                memcpy(&SizeOfImg, Hdr + PeOff + 0x18 + 0x38, 4);
                ImageSize = SizeOfImg;
            }
            const size_t SecTbl = (size_t)PeOff + 0x18u + OptSz;
            for (uint16_t S = 0; S < NumSecs && SecTbl + (size_t)(S + 1) * 40u <= sizeof(Hdr); ++S) {
                const uint8_t* Sh = Hdr + SecTbl + (size_t)S * 40u;
                uint32_t VirtSz = 0, VirtAddr = 0, RawSz = 0, Chars = 0;
                memcpy(&VirtSz, Sh + 8, 4);
                memcpy(&VirtAddr, Sh + 12, 4);
                memcpy(&RawSz, Sh + 16, 4);
                memcpy(&Chars, Sh + 36, 4);
                if ((Chars & 0x20000000u) == 0u) continue; // IMAGE_SCN_MEM_EXECUTE
                const uint64_t Span = (VirtSz > RawSz) ? VirtSz : RawSz;
                if (Span > 0) ExecRanges.emplace_back(ImageBase + VirtAddr, ImageBase + VirtAddr + Span);
            }
        }
    }
    if (ExecRanges.empty()) {
        if (ImageSize == 0) return;
        ExecRanges.emplace_back(ImageBase, ImageBase + ImageSize);
    }

    size_t RdmsrCnt = 0, WrmsrCnt = 0, CrCnt = 0, SysCnt = 0, TotalHooked = 0;
    const bool WantRdmsr = !UnicornEmu::RdmsrInsnHookSupported;
    const bool WantWrmsr = !UnicornEmu::WrmsrInsnHookSupported;
    using Cr8CodeFn = void(*)(uc_engine*, uint64_t, uint32_t, void*);
    static Cr8CodeFn Cr8CodePtr = OnPrivilegedSiteHook;

    auto TryInstall = [&](uint64_t SiteVa, const uint8_t* CodePtr, size_t Avail, int Category) {
        ZydisDecodedInstruction Instr;
        ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, CodePtr, Avail, &Instr, Ops)) || Instr.length == 0)
            return;
        bool Match = false;
        if (Category == 1) {
            Match = (WantRdmsr && Instr.mnemonic == ZYDIS_MNEMONIC_RDMSR);
        } else if (Category == 2) {
            Match = (WantWrmsr && Instr.mnemonic == ZYDIS_MNEMONIC_WRMSR);
        } else if (Category == 3) {
            Match = (Instr.mnemonic == ZYDIS_MNEMONIC_MOV &&
                ((Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                  (Ops[0].reg.value == ZYDIS_REGISTER_CR8 || Ops[0].reg.value == ZYDIS_REGISTER_CR3)) ||
                 (Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[1].reg.value == ZYDIS_REGISTER_CR8)));
        } else if (Category == 4) {
            Match = (Instr.mnemonic == ZYDIS_MNEMONIC_XGETBV ||
                     Instr.mnemonic == ZYDIS_MNEMONIC_XSETBV ||
                     Instr.mnemonic == ZYDIS_MNEMONIC_RDPMC ||
                     Instr.mnemonic == ZYDIS_MNEMONIC_INVPCID);
        }
        if (!Match) return;
        bool NeedInstall = false;
        {
            std::lock_guard<std::mutex> G(gCr8HookLock);
            auto& Set = gInstalledCr8Sites[Uc];
            if (!Set.contains(SiteVa)) {
                Set.insert(SiteVa);
                NeedInstall = true;
            }
        }
        if (!NeedInstall) return;
        uc_hook Hk = 0;
        if (uc_hook_add(Uc, &Hk, UC_HOOK_CODE, (void*)Cr8CodePtr, nullptr, SiteVa, SiteVa) == UC_ERR_OK) {
            // Startup scan runs before execution; no TBs exist yet.
            TotalHooked++;
            if (Category == 1) RdmsrCnt++;
            else if (Category == 2) WrmsrCnt++;
            else if (Category == 3) CrCnt++;
            else SysCnt++;
        }
    };

    for (const auto& Range : ExecRanges) {
        uint64_t Cur = Range.first;
        while (Cur < Range.second) {
            uint64_t AllocBase = 0, AllocSz = 0;
            void* Host = nullptr;
            if (!UnicornMem::FindAllocation(Cur, AllocBase, Host, AllocSz) || !Host || AllocSz == 0) {
                Cur += 0x1000ULL;
                continue;
            }
            const uint64_t SpanEnd = (Range.second < (AllocBase + AllocSz)) ? Range.second : (AllocBase + AllocSz);
            if (SpanEnd <= Cur) {
                Cur += 0x1000ULL;
                continue;
            }
            const uint8_t* Buf = static_cast<const uint8_t*>(Host) + (Cur - AllocBase);
            const size_t Len = (size_t)(SpanEnd - Cur);
            for (size_t I = 0; I + 2 <= Len; ++I) {
                const uint8_t B0 = Buf[I];
                if (B0 == 0x0Fu) {
                    const uint8_t B1 = Buf[I + 1];
                    if (B1 == 0x32u && WantRdmsr) {
                        TryInstall(Cur + I, Buf + I, Len - I, 1);
                    } else if (B1 == 0x30u && WantWrmsr) {
                        TryInstall(Cur + I, Buf + I, Len - I, 2);
                    } else if (B1 == 0x33u) {
                        TryInstall(Cur + I, Buf + I, Len - I, 4);
                    } else if (B1 == 0x01u && I + 3 <= Len && (Buf[I + 2] == 0xD0u || Buf[I + 2] == 0xD1u)) {
                        TryInstall(Cur + I, Buf + I, Len - I, 4);
                    } else if (B1 == 0x22u && I + 3 <= Len && Buf[I + 2] >= 0xD8u && Buf[I + 2] <= 0xDFu) {
                        TryInstall(Cur + I, Buf + I, Len - I, 3);
                    }
                } else if ((B0 == 0x44u || B0 == 0x45u) && I + 4 <= Len && Buf[I + 1] == 0x0Fu &&
                           (Buf[I + 2] == 0x20u || Buf[I + 2] == 0x22u) &&
                           Buf[I + 3] >= 0xC0u && Buf[I + 3] <= 0xC7u) {
                    TryInstall(Cur + I, Buf + I, Len - I, 3);
                } else if (B0 == 0x41u && I + 4 <= Len && Buf[I + 1] == 0x0Fu && Buf[I + 2] == 0x22u &&
                           Buf[I + 3] >= 0xD8u && Buf[I + 3] <= 0xDFu) {
                    TryInstall(Cur + I, Buf + I, Len - I, 3);
                } else if (B0 == 0x66u && I + 4 <= Len && Buf[I + 1] == 0x0Fu && Buf[I + 2] == 0x38u && Buf[I + 3] == 0x82u) {
                    TryInstall(Cur + I, Buf + I, Len - I, 4);
                }
            }
            Cur = SpanEnd;
        }
    }
    if (TotalHooked > 0) {
        Logger::Log("{YEL}FAST TCG MODE: pre-hooked %zu privileged/MSR sites (rdmsr=%zu wrmsr=%zu cr=%zu sys=%zu){RESET}\n",
            TotalHooked, RdmsrCnt, WrmsrCnt, CrCnt, SysCnt);
    }
}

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

    uc_hook HhHvPage;
    Err = uc_hook_add(Uc, &HhHvPage, UC_HOOK_MEM_READ, (void*)Hooks::OnHypervisorSharedPageRead, nullptr,
        HYPERVISOR_SHARED_PAGE_BASE_UC, HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000 - 1);
    if (Err == UC_ERR_OK) {
        Logger::Log("{CYN}Watchpoint: HypervisorSharedPage reads (0x%llx - 0x%llx){RESET}\n",
            HYPERVISOR_SHARED_PAGE_BASE_UC, HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000 - 1);
    } else {
        Logger::Log("{YEL}HypervisorSharedPage hook failed: %s{RESET}\n", uc_strerror(Err));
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

namespace {
thread_local uint64_t tBatchPendingBlocks = 0;
thread_local uint64_t tBatchPendingInsns = 0;
thread_local std::vector<KevlarTelemetry::BbRingEntry> tBatchPendingBbRing;
}

void UnicornEmu::FlushBatchTelemetry() {
    if (tBatchPendingBlocks > 0) {
        KevlarTelemetry::Get().TotalBlocks.fetch_add(tBatchPendingBlocks, std::memory_order_relaxed);
        tBatchPendingBlocks = 0;
    }
    if (tBatchPendingInsns > 0) {
        KevlarTelemetry::Get().TotalInsns.fetch_add(tBatchPendingInsns, std::memory_order_relaxed);
        tBatchPendingInsns = 0;
    }
    if (!tBatchPendingBbRing.empty()) {
        KevlarTelemetry::RecordBbBatch(tBatchPendingBbRing.data(), tBatchPendingBbRing.size(), KevlarGlobal::BbRingCapacity);
        tBatchPendingBbRing.clear();
    }
}

void UnicornEmu::InstallBatchExecutionHooks(uc_engine* Uc) {
    if (!Uc)
        return;
    {
        std::lock_guard<std::mutex> G(gCr8HookLock);
        if (gInstalledExecHookEngines.contains(Uc))
            return;
        gInstalledExecHookEngines.insert(Uc);
    }
    uc_hook Hh;
    {
        static auto OnSelfRefPteWrite = [](uc_engine* Uc, uc_mem_type Type, uint64_t Addr, int Size, int64_t Value, void*) {
            (void)Type;
            GuestPageTables::ApplySelfRefWriteThrough(Uc, Addr, Size, (uint64_t)Value);
        };
        using SelfRefWriteFn = void(*)(uc_engine*, uc_mem_type, uint64_t, int, int64_t, void*);
        static SelfRefWriteFn SelfRefWritePtr = OnSelfRefPteWrite;
        uc_hook SelfRefWh = 0;
        uc_hook_add(Uc, &SelfRefWh, UC_HOOK_MEM_WRITE, (void*)SelfRefWritePtr, nullptr,
            GuestPageTables::kSelfRefWindowStart, GuestPageTables::kSelfRefWindowEnd);
    }
    if (KevlarGlobal::MaxInsns > 0) {
        static auto OnBatchInsn = [](uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
            (void)Size; (void)UserData;
            if (Addr >= SENTINEL_BASE_UC && Addr < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE)
                return;
            uint64_t Count = KevlarTelemetry::Get().TotalInsns.fetch_add(1, std::memory_order_relaxed) + 1;
            if (KevlarGlobal::StopRequested || (KevlarGlobal::MaxInsns > 0 && Count >= KevlarGlobal::MaxInsns)) {
                if (!KevlarGlobal::StopRequested && Count >= KevlarGlobal::MaxInsns) {
                    KevlarGlobal::StopRequested = true;
                    KevlarGlobal::SetStopReason("max_insns");
                }
                uc_emu_stop(Uc);
            }
        };
        using InsnFn = void(*)(uc_engine*, uint64_t, uint32_t, void*);
        static InsnFn InsnPtr = OnBatchInsn;
        uc_hook_add(Uc, &Hh, UC_HOOK_CODE, (void*)InsnPtr, nullptr, 1, 0);
    }
    {
        using Cr8CodeFn = void(*)(uc_engine*, uint64_t, uint32_t, void*);
        static Cr8CodeFn Cr8CodePtr = OnPrivilegedSiteHook;

        static auto OnBatchBlock = [](uc_engine* Uc, uint64_t Addr, uint32_t Size, void* UserData) {
            (void)UserData;
            if (KevlarGlobal::StopRequested) {
                uc_emu_stop(Uc);
                return;
            }
            struct L1BbEntry {
                uint64_t Key;
                uint32_t Insns;
                uint8_t Flags; // bit 0: known non-SSE2 scalar block
            };
            static constexpr size_t kL1BbMask = 16383u;
            static thread_local uc_engine* sLastProtUc = nullptr;
            static thread_local uint64_t sSeenProtEpoch = 0;
            static thread_local uint64_t sSeenCr3OvEpoch = 0;
            static thread_local uint64_t sSeenKstructEpoch = 0;
            static thread_local uc_engine* sLastScanUc = nullptr;
            static thread_local uint64_t sLastResetEpoch = 0;
            static thread_local std::unordered_map<uint64_t, uint32_t> sBbCache;
            static thread_local std::vector<L1BbEntry> sL1BbCache;
            static thread_local uint32_t sNewTbsSinceFlush = 0;
            static thread_local uint64_t sNewTbBytesSinceFlush = 0;
            static thread_local uint32_t sRipSampleCtr = 0;
            uint64_t& sPendingBlocks = tBatchPendingBlocks;
            uint64_t& sPendingInsns = tBatchPendingInsns;
            auto& sPendingBbRing = tBatchPendingBbRing;
            auto FlushPendingTelemetry = []() {
                UnicornEmu::FlushBatchTelemetry();
            };
            if (GuestPageTables::FlushPendingWriteThrough(Uc)) {
                FlushPendingTelemetry();
                UnicornEmu::GetPendingSehResume().Active = true;
                UnicornEmu::GetPendingSehResume().TargetRip = Addr;
                uc_emu_stop(Uc);
                return;
            }
            if (sLastProtUc != Uc) {
                sLastProtUc = Uc;
                sSeenProtEpoch = 0;
                sSeenCr3OvEpoch = 0;
                sSeenKstructEpoch = 0;
            }
            if (!KevlarGlobal::ProfileKstructPath.empty()) {
                const uint64_t CurKsEpoch = UnicornEmu::KstructWatchEpoch.load(std::memory_order_acquire);
                if (sSeenKstructEpoch != CurKsEpoch) {
                    sSeenKstructEpoch = CurKsEpoch;
                    UnicornEmu::SyncKstructWatchesOnEngine(Uc);
                }
            }
            if (sSeenProtEpoch != UnicornMem::GetProtectionEpoch()) {
                if (UnicornMem::SyncEngineProtections(Uc, sSeenProtEpoch, Addr)) {
                    FlushPendingTelemetry();
                    UnicornEmu::GetPendingSehResume().Active = true;
                    UnicornEmu::GetPendingSehResume().TargetRip = Addr;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            if (sSeenCr3OvEpoch != GuestPageTables::GetCr3OverrideEpoch()) {
                if (GuestPageTables::SyncEngineCr3Overrides(Uc, sSeenCr3OvEpoch)) {
                    FlushPendingTelemetry();
                    UnicornEmu::GetPendingSehResume().Active = true;
                    UnicornEmu::GetPendingSehResume().TargetRip = Addr;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            if (Addr >= SENTINEL_BASE_UC && Addr < SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
                FlushPendingTelemetry();
                return;
            }
            if (KeHasPendingKernelApcsFast()) {
                bool Delivered = false;
                {
                    GdbStub::ScopedHostCallback HostCb(Uc);
                    Delivered = KeDeliverPendingApcsForCurrentThread();
                }
                if (Delivered) {
                    FlushPendingTelemetry();
                    UnicornEmu::GetPendingSehResume().Active = true;
                    UnicornEmu::GetPendingSehResume().TargetRip = Addr;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            const uint64_t CurResetEpoch = gCr8ResetEpoch.load(std::memory_order_acquire);
            if (sLastScanUc != Uc || sLastResetEpoch != CurResetEpoch) {
                sLastScanUc = Uc;
                sLastResetEpoch = CurResetEpoch;
                sBbCache.clear();
                if (sL1BbCache.size() != (kL1BbMask + 1u)) {
                    sL1BbCache.assign(kL1BbMask + 1u, L1BbEntry{});
                } else {
                    std::fill(sL1BbCache.begin(), sL1BbCache.end(), L1BbEntry{});
                }
                sNewTbsSinceFlush = 0;
                sNewTbBytesSinceFlush = 0;
            }

            const uint32_t ClampedSize = (Size > 0 && Size <= 4096) ? Size : 16;
            const uint64_t ScanKey = Addr ^ ((uint64_t)ClampedSize << 48);
            const size_t L1Idx = static_cast<size_t>(((Addr >> 2) ^ (Addr >> 14)) & kL1BbMask);
            const bool L1Hit = (sL1BbCache[L1Idx].Key == ScanKey && (sL1BbCache[L1Idx].Flags & 1u) != 0u);
            const bool FastMode =
                !UnicornEmu::DiagnosticHooksEnabled &&
                !ExecTrace::IsTraceOrCheckEnabled() &&
                !EdgeCoverage::IsEnabled() &&
                KevlarGlobal::BbRingCapacity == 0;
            if (FastMode && L1Hit) {
                sPendingBlocks++;
                if (KevlarGlobal::MaxInsns == 0) {
                    sPendingInsns += sL1BbCache[L1Idx].Insns;
                }
                if ((++sRipSampleCtr & 255u) == 0u) {
                    UnicornEmu::LastObservedRip.store(Addr, std::memory_order_relaxed);
                }
                if (sPendingBlocks >= 4096u) {
                    FlushPendingTelemetry();
                }
                return;
            }

            if (L1Hit) {
                sPendingBlocks++;
                if (KevlarGlobal::MaxInsns == 0) {
                    sPendingInsns += sL1BbCache[L1Idx].Insns;
                }
                const bool InDriverRangeFast = (Addr >= DRIVER_BASE_UC && Addr < DRIVER_BASE_UC + 0x10000000ULL);
                if ((++sRipSampleCtr & 255u) == 0u) {
                    UnicornEmu::LastObservedRip.store(Addr, std::memory_order_relaxed);
                }
                if (UnicornEmu::DiagnosticHooksEnabled && InDriverRangeFast) {
                    int CurRingIdx = RipRingIdx.fetch_add(1, std::memory_order_relaxed);
                    auto& RingEnt = RipRingBuf[CurRingIdx % RIP_RING_SIZE];
                    RingEnt.Rip = Addr;
                    RingEnt.Rax = 0;
                    RipRingTotal.fetch_add(1, std::memory_order_relaxed);
                }
                if (ExecTrace::IsTraceOrCheckEnabled()) {
                    ExecTrace::OnBlock(Uc, Addr, Size);
                    if (KevlarGlobal::StopRequested) {
                        FlushPendingTelemetry();
                        return;
                    }
                }
                if (EdgeCoverage::IsEnabled()) {
                    EdgeCoverage::RecordBlock(Addr);
                }
                if (KevlarGlobal::BbRingCapacity > 0) {
                    uint64_t Rva = (Addr >= DRIVER_BASE_UC) ? (Addr - DRIVER_BASE_UC) : 0;
                    sPendingBbRing.push_back({ Addr, Rva, Size });
                    if (sPendingBbRing.size() >= 4096u) {
                        KevlarTelemetry::RecordBbBatch(sPendingBbRing.data(), sPendingBbRing.size(), KevlarGlobal::BbRingCapacity);
                        sPendingBbRing.clear();
                    }
                }
                if (sPendingBlocks >= 4096u) {
                    FlushPendingTelemetry();
                }
                if (KevlarGlobal::StopRequested) {
                    FlushPendingTelemetry();
                    uc_emu_stop(Uc);
                }
                return;
            }

            UnicornEmu::LastObservedRip.store(Addr, std::memory_order_relaxed);
            sPendingBlocks++;
            const bool InDriverRange = (Addr >= DRIVER_BASE_UC && Addr < DRIVER_BASE_UC + 0x10000000ULL);
            if (InDriverRange && !UnicornEmu::GetPendingSehResume().Active) {
                uint64_t FastNextRip = 0;
                uint32_t FastInsns = 0;
                if (Sse2Fastpath::TryExecPureSse2Run(Uc, Addr, FastNextRip, FastInsns)) {
                    if (KevlarGlobal::MaxInsns == 0) {
                        sPendingInsns += FastInsns;
                    }
                    FlushPendingTelemetry();
                    auto& Resume = UnicornEmu::GetPendingSehResume();
                    Resume.Active = true;
                    Resume.TargetRip = FastNextRip;
                    Resume.ResetCpuOldException = false;
                    Resume.FlushTbBeforeResume = false;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            if (UnicornEmu::DiagnosticHooksEnabled && InDriverRange) {
                int CurRingIdx = RipRingIdx.fetch_add(1, std::memory_order_relaxed);
                auto& RingEnt = RipRingBuf[CurRingIdx % RIP_RING_SIZE];
                RingEnt.Rip = Addr;
                RingEnt.Rax = 0;
                RipRingTotal.fetch_add(1, std::memory_order_relaxed);
            }
            if (ExecTrace::IsTraceOrCheckEnabled()) {
                ExecTrace::OnBlock(Uc, Addr, Size);
                if (KevlarGlobal::StopRequested) {
                    FlushPendingTelemetry();
                    return;
                }
            }
            if (EdgeCoverage::IsEnabled()) {
                EdgeCoverage::RecordBlock(Addr);
            }

            auto CacheIt = sBbCache.find(ScanKey);
            const bool CacheHit = (CacheIt != sBbCache.end());
            const bool NeedCr8Scan = (ClampedSize >= 2) && !CacheHit;
            const bool NeedInsnCount = (KevlarGlobal::MaxInsns == 0) && !CacheHit;
            uint32_t BlockInsns = CacheHit ? CacheIt->second : 1u;

            uint8_t LocalBuf[4096];
            uint32_t ResolvedLen = 0;
            const uint8_t* HostCode = nullptr;
            if (NeedCr8Scan || NeedInsnCount) {
                HostCode = ResolveContiguousCodeSpan(Uc, Addr, ClampedSize, LocalBuf, sizeof(LocalBuf), ResolvedLen);
            }

            // Zero-patch inline CR8, lazy MSR, Ring-0 special, and VEX-128/VZERO* discovery (cached per TB).
            if (NeedCr8Scan && HostCode && ResolvedLen >= 2) {
                bool MaybeSpecial = false;
                for (uint32_t I = 0; I + 1 < ResolvedLen; ++I) {
                    if (HostCode[I] == 0x0Fu) {
                        uint8_t Op2 = HostCode[I + 1];
                        if (Op2 == 0x20u || Op2 == 0x22u || Op2 == 0x01u || Op2 == 0x06u ||
                            Op2 == 0x08u || Op2 == 0x09u || Op2 == 0x30u || Op2 == 0x32u ||
                            Op2 == 0x33u || Op2 == 0x38u ||
                            (UnicornEmu::DiagnosticHooksEnabled && InDriverRange &&
                             (Op2 == 0x28u || Op2 == 0x29u || Op2 == 0x2Bu ||
                              Op2 == 0x6Fu || Op2 == 0x7Fu || Op2 == 0xE7u))) {
                            MaybeSpecial = true;
                            break;
                        }
                    } else if (HostCode[I] == 0xC4u || HostCode[I] == 0xC5u) {
                        MaybeSpecial = true;
                        break;
                    }
                }
                if (MaybeSpecial) {
                    bool AddedNewCr8Hook = false;
                    uint32_t Off = 0;
                    ZydisDecodedInstruction Instr;
                    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
                    while (Off < ResolvedLen) {
                        if (!ZYAN_SUCCESS(ZydisDecoderDecodeFull(&UnicornEmu::Decoder, HostCode + Off, ResolvedLen - Off, &Instr, Ops)) || Instr.length == 0)
                            break;
                        const bool IsMovCr8 = (Instr.mnemonic == ZYDIS_MNEMONIC_MOV &&
                            ((Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER &&
                              (Ops[0].reg.value == ZYDIS_REGISTER_CR8 || Ops[0].reg.value == ZYDIS_REGISTER_CR3)) ||
                             (Ops[1].type == ZYDIS_OPERAND_TYPE_REGISTER && Ops[1].reg.value == ZYDIS_REGISTER_CR8)));
                        const bool IsLazyMsr =
                            (!UnicornEmu::RdmsrInsnHookSupported && Instr.mnemonic == ZYDIS_MNEMONIC_RDMSR) ||
                            (!UnicornEmu::WrmsrInsnHookSupported && Instr.mnemonic == ZYDIS_MNEMONIC_WRMSR);
                        const bool IsSpecialSysInsn = (
                            Instr.mnemonic == ZYDIS_MNEMONIC_XGETBV ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_XSETBV ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_CLTS ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_INVD ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_WBINVD ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_INVLPG ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_RDPMC ||
                            Instr.mnemonic == ZYDIS_MNEMONIC_INVPCID ||
                            IsInterceptedVexInsn(Instr, Ops));
                        if (IsMovCr8 || IsLazyMsr || IsSpecialSysInsn) {
                            uint64_t Cr8Va = Addr + Off;
                            bool NeedInstall = false;
                            {
                                std::lock_guard<std::mutex> G(gCr8HookLock);
                                auto& Set = gInstalledCr8Sites[Uc];
                                if (!Set.contains(Cr8Va)) {
                                    Set.insert(Cr8Va);
                                    NeedInstall = true;
                                }
                            }
                            if (NeedInstall) {
                                uc_hook Cr8Hk = 0;
                                if (uc_hook_add(Uc, &Cr8Hk, UC_HOOK_CODE, (void*)Cr8CodePtr, nullptr, Cr8Va, Cr8Va) == UC_ERR_OK) {
                                    AddedNewCr8Hook = true;
                                }
                            }
                        } else if (UnicornEmu::DiagnosticHooksEnabled && InDriverRange &&
                                   (Instr.mnemonic == ZYDIS_MNEMONIC_MOVAPS ||
                                    Instr.mnemonic == ZYDIS_MNEMONIC_MOVAPD ||
                                    Instr.mnemonic == ZYDIS_MNEMONIC_MOVDQA ||
                                    Instr.mnemonic == ZYDIS_MNEMONIC_MOVNTPS ||
                                    Instr.mnemonic == ZYDIS_MNEMONIC_MOVNTPD ||
                                    Instr.mnemonic == ZYDIS_MNEMONIC_MOVNTDQ)) {
                            bool HasMemOp = false;
                            for (uint8_t OpI = 0; OpI < Instr.operand_count; ++OpI) {
                                if (Ops[OpI].type == ZYDIS_OPERAND_TYPE_MEMORY) {
                                    HasMemOp = true;
                                    break;
                                }
                            }
                            if (HasMemOp) {
                                uint64_t InsnVa = Addr + Off;
                                bool NeedInstall = false;
                                {
                                    std::lock_guard<std::mutex> G(gCr8HookLock);
                                    auto& Set = gInstalledSseSites[Uc];
                                    if (!Set.contains(InsnVa)) {
                                        Set.insert(InsnVa);
                                        NeedInstall = true;
                                    }
                                }
                                if (NeedInstall) {
                                    uc_hook SseHk = 0;
                                    if (uc_hook_add(Uc, &SseHk, UC_HOOK_CODE, (void*)UnicornEmu::Hooks::OnSseAlignCheck, nullptr, InsnVa, InsnVa) == UC_ERR_OK) {
                                        AddedNewCr8Hook = true;
                                    }
                                }
                            }
                        }
                        Off += Instr.length;
                    }
                    if (AddedNewCr8Hook) {
                        if (sBbCache.size() > 524288) sBbCache.clear();
                        sBbCache[ScanKey] = BlockInsns;
                        uc_ctl_remove_cache(Uc, Addr, Addr + ResolvedLen);
                        FlushPendingTelemetry();
                        UnicornEmu::GetPendingSehResume().Active = true;
                        UnicornEmu::GetPendingSehResume().TargetRip = Addr;
                        uc_emu_stop(Uc);
                        return;
                    }
                }
            }

            if (!CacheHit) {
                if (NeedInsnCount && HostCode && ResolvedLen > 0) {
                    uint32_t Decoded = 0;
                    uint32_t Off = 0;
                    ZydisDecodedInstruction Instr;
                    while (Off < ResolvedLen) {
                        if (ZYAN_SUCCESS(ZydisDecoderDecodeInstruction(&UnicornEmu::Decoder, (ZydisDecoderContext*)nullptr, HostCode + Off, ResolvedLen - Off, &Instr)) && Instr.length > 0) {
                            Decoded++;
                            Off += Instr.length;
                        } else {
                            Decoded++;
                            break;
                        }
                    }
                    if (Decoded > 0) BlockInsns = Decoded;
                }
                if (sBbCache.size() > 524288) sBbCache.clear();
                sBbCache[ScanKey] = BlockInsns;
                sNewTbsSinceFlush++;
                sNewTbBytesSinceFlush += ClampedSize;
                // Periodically flush Unicorn's TCG code_gen_buffer outside active JIT frames
                // so giant branchless SIMD regions cannot hit the guard-page write AV,
                // clearing both caches so re-translated blocks are accurately recounted.
                if (sNewTbsSinceFlush >= 120000u || sNewTbBytesSinceFlush >= (96u * 1024u * 1024u)) {
                    sNewTbsSinceFlush = 0;
                    sNewTbBytesSinceFlush = 0;
                    sBbCache.clear();
                    std::fill(sL1BbCache.begin(), sL1BbCache.end(), L1BbEntry{});
                    FlushPendingTelemetry();
                    auto& Resume = UnicornEmu::GetPendingSehResume();
                    Resume.Active = true;
                    Resume.TargetRip = Addr;
                    Resume.ResetCpuOldException = false;
                    Resume.FlushTbBeforeResume = true;
                    uc_emu_stop(Uc);
                    return;
                }
            }
            // Populate direct-mapped L1 slot as a known non-SSE2 scalar block.
            sL1BbCache[L1Idx] = L1BbEntry{ ScanKey, BlockInsns, 1u };
            if (KevlarGlobal::MaxInsns == 0) {
                sPendingInsns += BlockInsns;
            }
            if (sPendingBlocks >= 4096u) {
                FlushPendingTelemetry();
            }
            if (KevlarGlobal::BbRingCapacity > 0) {
                uint64_t Rva = (Addr >= DRIVER_BASE_UC) ? (Addr - DRIVER_BASE_UC) : 0;
                sPendingBbRing.push_back({ Addr, Rva, Size });
                if (sPendingBbRing.size() >= 4096u) {
                    KevlarTelemetry::RecordBbBatch(sPendingBbRing.data(), sPendingBbRing.size(), KevlarGlobal::BbRingCapacity);
                    sPendingBbRing.clear();
                }
            }
            if (KevlarGlobal::StopRequested) {
                FlushPendingTelemetry();
                uc_emu_stop(Uc);
            }
        };
        using BlockFn = void(*)(uc_engine*, uint64_t, uint32_t, void*);
        static BlockFn BlockPtr = OnBatchBlock;
        if (KevlarGlobal::FastTcgMode) {
            UnicornEmu::ScanAndHookFastTcgPrivilegedSites(Uc, DRIVER_BASE_UC, 0);
            Logger::Log("{YEL}FAST TCG MODE: Skipping global UC_HOOK_BLOCK (TCG block chaining enabled){RESET}\n");
        } else {
            uc_hook_add(Uc, &Hh, UC_HOOK_BLOCK, (void*)BlockPtr, nullptr, 1, 0);
        }
    }
}
