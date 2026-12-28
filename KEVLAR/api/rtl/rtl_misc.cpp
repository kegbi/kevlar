#include "include/common.h"
#include "rtl_misc.h"
#include "core/exception/seh_dispatch.h"
#include "core/exception/seh_unwind_helpers.h"
#include "core/loader/environment.h"
#include "host/config/kevlar_telemetry.h"
#include <cstdio>
#include <vector>

static uc_engine* GetActiveEngineForMisc() {
    auto* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

static uint32_t KernelRtlRandomStep(uint32_t Seed) {
    // NT kernel RtlRandomEx LCG: (0x7FFFFFED * Seed + 0x7FFFFFC3) % 0x7FFFFFFF.
    // Preserves kernel-mode invariants: return value in [0, 0x7FFFFFFE] (bit 31 clear)
    // and *Seed == return value.
    return (uint32_t)((0x7FFFFFEDULL * (uint64_t)Seed + 0x7FFFFFC3ULL) % 0x7FFFFFFFULL);
}

uint64_t h_RtlRandom(unsigned long* seed) {
    if (!seed) return 0;
    ULONG LocalSeed = 0;
    if (!UnicornMem::ReadGuestBytes(GetActiveEngineForMisc(), (uint64_t)seed, &LocalSeed, sizeof(LocalSeed)))
        return 0;
    const ULONG Result = KernelRtlRandomStep(LocalSeed);
    UnicornMem::WriteGuestBytes(GetActiveEngineForMisc(), (uint64_t)seed, &Result, sizeof(Result));
    return (uint32_t)Result;
}

uint64_t h_RtlRandomEx(unsigned long* seed) {
    if (!seed) return 0;
    ULONG LocalSeed = 0;
    if (!UnicornMem::ReadGuestBytes(GetActiveEngineForMisc(), (uint64_t)seed, &LocalSeed, sizeof(LocalSeed)))
        return 0;
    const ULONG Result = KernelRtlRandomStep(LocalSeed);
    UnicornMem::WriteGuestBytes(GetActiveEngineForMisc(), (uint64_t)seed, &Result, sizeof(Result));
    return (uint32_t)Result;
}

NTSTATUS h_RtlGetVersion(RTL_OSVERSIONINFOW* lpVersionInformation) {
    auto HostInfo = lpVersionInformation ? UcPtr(lpVersionInformation) : nullptr;
    if (!HostInfo || HostInfo->dwOSVersionInfoSize < sizeof(RTL_OSVERSIONINFOW))
        return STATUS_INVALID_PARAMETER;
    const auto OsVer = KevlarTelemetry::GetEffectiveOsVersion();
    const ULONG SavedSize = HostInfo->dwOSVersionInfoSize;
    HostInfo->dwOSVersionInfoSize = SavedSize;
    HostInfo->dwMajorVersion = OsVer.Major;
    HostInfo->dwMinorVersion = OsVer.Minor;
    HostInfo->dwBuildNumber = OsVer.Build;
    HostInfo->dwPlatformId = VER_PLATFORM_WIN32_NT;
    memset(HostInfo->szCSDVersion, 0, sizeof(HostInfo->szCSDVersion));
    if (SavedSize >= sizeof(RTL_OSVERSIONINFOEXW)) {
        auto* ExInfo = (RTL_OSVERSIONINFOEXW*)HostInfo;
        ExInfo->wServicePackMajor = 0;
        ExInfo->wServicePackMinor = 0;
        ExInfo->wSuiteMask = OsVer.SuiteMask;
        ExInfo->wProductType = (BYTE)OsVer.ProductType;
        ExInfo->wReserved = 0;
    }
    Logger::Log("  {GRY}%u.%u.%u (ubr=%u product=%u suite=0x%x){RESET}\n",
        OsVer.Major, OsVer.Minor, OsVer.Build, OsVer.Ubr, OsVer.ProductType, (unsigned)OsVer.SuiteMask);
    return STATUS_SUCCESS;
}

void h_RtlTimeToTimeFields(PLARGE_INTEGER Time, PTIME_FIELDS TimeFields) {
    if (!Time || !TimeFields) return;
    LARGE_INTEGER LocalTime = { 0 };
    if (!UnicornMem::ReadGuestBytes(GetActiveEngineForMisc(), (uint64_t)Time, &LocalTime, sizeof(LocalTime)))
        return;
    TIME_FIELDS LocalTf = { 0 };
    typedef void(NTAPI* FnRtlTimeToTimeFields)(PLARGE_INTEGER, PTIME_FIELDS);
    static auto Fn = (FnRtlTimeToTimeFields)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlTimeToTimeFields");
    if (Fn)
        Fn(&LocalTime, &LocalTf);
    UnicornMem::WriteGuestBytes(GetActiveEngineForMisc(), (uint64_t)TimeFields, &LocalTf, sizeof(TIME_FIELDS));
}

BOOLEAN h_RtlTimeFieldsToTime(PTIME_FIELDS TimeFields, PLARGE_INTEGER Time) {
    if (!TimeFields || !Time) return FALSE;
    TIME_FIELDS LocalTf = { 0 };
    if (!UnicornMem::ReadGuestBytes(GetActiveEngineForMisc(), (uint64_t)TimeFields, &LocalTf, sizeof(LocalTf)))
        return FALSE;
    LARGE_INTEGER LocalTime = { 0 };
    typedef BOOLEAN(NTAPI* FnRtlTimeFieldsToTime)(PTIME_FIELDS, PLARGE_INTEGER);
    static auto Fn = (FnRtlTimeFieldsToTime)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlTimeFieldsToTime");
    BOOLEAN Result = FALSE;
    if (Fn)
        Result = Fn(&LocalTf, &LocalTime);
    if (Result)
        UnicornMem::WriteGuestBytes(GetActiveEngineForMisc(), (uint64_t)Time, &LocalTime, sizeof(LocalTime));
    Logger::Log("{GRY}\tRtlTimeFieldsToTime: %04d-%02d-%02d %02d:%02d:%02d -> %s{RESET}\n",
        LocalTf.Year, LocalTf.Month, LocalTf.Day, LocalTf.Hour, LocalTf.Minute, LocalTf.Second,
        Result ? "OK" : "FAIL");
    return Result;
}

PIMAGE_NT_HEADERS h_RtlImageNtHeader(PVOID ImageBase) {
    auto HostBase = (uint8_t*)UnicornMem::UcToHost((uint64_t)ImageBase);
    if (!HostBase) return nullptr;
    auto Dos = (PIMAGE_DOS_HEADER)HostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE) return nullptr;
    auto Nt = (PIMAGE_NT_HEADERS)(HostBase + Dos->e_lfanew);
    return (PIMAGE_NT_HEADERS)((uint64_t)ImageBase + Dos->e_lfanew);
}

PRUNTIME_FUNCTION h_RtlLookupFunctionEntry(uint64_t ControlPc, uint64_t* ImageBase, PVOID HistoryTable) {
    auto HostImageBase = UcPtr(ImageBase);
    auto LookupInImage = [&](uint64_t BaseUc, uint64_t ModSize, uint8_t* HostBase) -> PRUNTIME_FUNCTION {
        if (!HostBase || ControlPc < BaseUc || ControlPc >= BaseUc + ModSize)
            return nullptr;
        auto DosHdr = (PIMAGE_DOS_HEADER)HostBase;
        if (DosHdr->e_magic != IMAGE_DOS_SIGNATURE)
            return nullptr;
        auto NtHdr = (PIMAGE_NT_HEADERS)(HostBase + DosHdr->e_lfanew);
        if (NtHdr->Signature != IMAGE_NT_SIGNATURE)
            return nullptr;
        auto ExcDir = &NtHdr->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXCEPTION];
        if (!ExcDir->VirtualAddress || !ExcDir->Size)
            return nullptr;
        auto FuncTable = (PRUNTIME_FUNCTION)(HostBase + ExcDir->VirtualAddress);
        DWORD Count = ExcDir->Size / sizeof(RUNTIME_FUNCTION);
        uint32_t Rva = (uint32_t)(ControlPc - BaseUc);
        for (DWORD I = 0; I < Count; I++) {
            if (Rva >= FuncTable[I].BeginAddress && Rva < FuncTable[I].EndAddress) {
                if (HostImageBase) *HostImageBase = BaseUc;
                return (PRUNTIME_FUNCTION)(BaseUc + ExcDir->VirtualAddress + I * sizeof(RUNTIME_FUNCTION));
            }
        }
        return nullptr;
    };

    if (ControlPc >= DRIVER_BASE_UC && ControlPc < DRIVER_BASE_UC + 0x10000000ULL) {
        if (HostImageBase) *HostImageBase = DRIVER_BASE_UC;
        if (auto Found = LookupInImage(DRIVER_BASE_UC, 0x10000000ULL, (uint8_t*)UnicornMem::UcToHost(DRIVER_BASE_UC)))
            return Found;
    }
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        if (ControlPc >= Mod.UcBase && ControlPc < Mod.UcBase + Mod.Size) {
            uint8_t* HostMod = (uint8_t*)UnicornMem::UcToHost(Mod.UcBase);
            if (!HostMod && Mod.Pe) HostMod = (uint8_t*)Mod.Pe->GetMappedImageBase();
            if (auto Found = LookupInImage(Mod.UcBase, Mod.Size, HostMod))
                return Found;
        }
    }
    Logger::Log("{RED}\tRtlLookupFunctionEntry: 0x%llx not found{RESET}\n", ControlPc);
    return nullptr;
}

static bool ReadGuestQwordForUnwind(uc_engine* Uc, uint64_t Va, uint64_t& Out) {
    if (!Va) return false;
    return UnicornMem::ReadGuestBytes(Uc, Va, &Out, sizeof(Out));
}

struct KevlarNonvolatileContextPointers {
    uint64_t FloatingContext[16]; // +0x00..+0x7F (XMM0..XMM15 guest M128A*)
    uint64_t IntegerContext[16];  // +0x80..+0xFF (RAX..R15 guest PULONG64)
};

PVOID h_RtlVirtualUnwind(DWORD HandlerType, uint64_t ImageBase, uint64_t ControlPc, PRUNTIME_FUNCTION FunctionEntry,
    PCONTEXT ContextRecord, PVOID* HandlerData, uint64_t* EstablisherFrame, PVOID ContextPointers) {
    auto HostCtx = ContextRecord ? UcPtr(ContextRecord) : nullptr;
    auto HostEstFrame = EstablisherFrame ? UcPtr(EstablisherFrame) : nullptr;
    auto HostHd = HandlerData ? UcPtr(HandlerData) : nullptr;
    auto HostCtxPtrs = ContextPointers ? (KevlarNonvolatileContextPointers*)UcPtr((uint8_t*)ContextPointers) : nullptr;
    if (HostHd) *HostHd = nullptr;
    if (!HostCtx) return nullptr;

    uc_engine* Uc = GetActiveEngineForMisc();
    uint64_t FoundUcBase = 0;
    uint64_t ModSize = 0;
    uint8_t* HostImageBase = nullptr;
    if (SehDetail::FindModuleForAddress(ImageBase, FoundUcBase, ModSize, &HostImageBase) && HostImageBase) {
        if (FoundUcBase < ImageBase && ImageBase - FoundUcBase < ModSize) {
            const uint64_t Delta = ImageBase - FoundUcBase;
            HostImageBase += Delta;
            ModSize -= Delta;
        }
    } else {
        HostImageBase = (uint8_t*)UnicornMem::UcToHost(ImageBase);
        ModSize = 0;
        for (const auto& Mod : UnicornEmu::MappedSysMods) {
            if (Mod.UcBase == ImageBase) {
                if (!HostImageBase && Mod.Pe) {
                    HostImageBase = (uint8_t*)Mod.Pe->GetMappedImageBase();
                }
                ModSize = Mod.Size;
                break;
            }
        }
    }

    RUNTIME_FUNCTION_ENTRY LocalRf{};
    bool HaveRf = false;
    if (FunctionEntry) {
        if (UnicornMem::ReadGuestBytes(Uc, (uint64_t)FunctionEntry, &LocalRf, sizeof(LocalRf))) {
            HaveRf = true;
        } else if (HostImageBase && ModSize > 0 && (uint64_t)FunctionEntry >= ImageBase) {
            const uint64_t Off = (uint64_t)FunctionEntry - ImageBase;
            if (Off <= ModSize && ModSize - Off >= sizeof(LocalRf)) {
                memcpy(&LocalRf, HostImageBase + Off, sizeof(LocalRf));
                HaveRf = true;
            }
        }
    }

    if (!HostImageBase || ModSize == 0 || !HaveRf) {
        if (HostEstFrame) *HostEstFrame = HostCtx->Rsp;
        uint64_t RetRip = 0;
        ReadGuestQwordForUnwind(Uc, HostCtx->Rsp, RetRip);
        HostCtx->Rip = RetRip;
        HostCtx->Rsp += 8;
        return nullptr;
    }

    uint64_t* Gprs[16] = {
        &HostCtx->Rax, &HostCtx->Rcx, &HostCtx->Rdx, &HostCtx->Rbx,
        &HostCtx->Rsp, &HostCtx->Rbp, &HostCtx->Rsi, &HostCtx->Rdi,
        &HostCtx->R8,  &HostCtx->R9,  &HostCtx->R10, &HostCtx->R11,
        &HostCtx->R12, &HostCtx->R13, &HostCtx->R14, &HostCtx->R15
    };
    M128A* Xmms[16] = {
        &HostCtx->Xmm0,  &HostCtx->Xmm1,  &HostCtx->Xmm2,  &HostCtx->Xmm3,
        &HostCtx->Xmm4,  &HostCtx->Xmm5,  &HostCtx->Xmm6,  &HostCtx->Xmm7,
        &HostCtx->Xmm8,  &HostCtx->Xmm9,  &HostCtx->Xmm10, &HostCtx->Xmm11,
        &HostCtx->Xmm12, &HostCtx->Xmm13, &HostCtx->Xmm14, &HostCtx->Xmm15
    };

    const RUNTIME_FUNCTION_ENTRY* CurRf = &LocalRf;
    const UNWIND_INFO_HEADER* RootUnw = nullptr;
    uint32_t RootAlignedCodes = 0;
    bool InPrimaryProlog = false;
    uint32_t RvaInFunc = (ControlPc >= ImageBase) ? (uint32_t)(ControlPc - ImageBase) : 0;
    uint64_t EstFrame = HostCtx->Rsp;
    uint32_t SeenUnwind[16] = {};
    int SeenUnwindCount = 0;

    for (int ChainDepth = 0; ChainDepth < 8 && CurRf; ++ChainDepth) {
        bool Cycle = false;
        for (int S = 0; S < SeenUnwindCount; ++S) {
            if (SeenUnwind[S] == CurRf->UnwindInfoAddress) {
                Cycle = true;
                break;
            }
        }
        if (Cycle) {
            break;
        }
        if (SeenUnwindCount < 16) {
            SeenUnwind[SeenUnwindCount++] = CurRf->UnwindInfoAddress;
        }

        UNWIND_INFO_HEADER* UnwMut = nullptr;
        uint8_t Version = 0;
        uint8_t Flags = 0;
        uint32_t AlignedCodes = 0;
        if (!SehDetail::ValidateUnwindInfoHeader(HostImageBase, ModSize, CurRf->UnwindInfoAddress,
                &UnwMut, &Version, &Flags, &AlignedCodes)) {
            break;
        }
        const UNWIND_INFO_HEADER* Unw = UnwMut;
        RootUnw = Unw;
        RootAlignedCodes = AlignedCodes;
        const auto* Codes = (const UNWIND_CODE*)((const uint8_t*)Unw + sizeof(UNWIND_INFO_HEADER));
        uint8_t FrameReg = Unw->FrameRegisterOffset & 0x0F;
        uint64_t FrameOffset = (uint64_t)((Unw->FrameRegisterOffset >> 4) & 0x0F) * 16ULL;

        if (ChainDepth == 0 && Version == 2u && ControlPc >= ImageBase &&
            SehDetail::IsInEpilogV2(HostImageBase, ModSize, CurRf, Unw, RvaInFunc)) {
            uint64_t SavedEstFrame = (FrameReg != 0)
                ? (*Gprs[FrameReg] - FrameOffset)
                : HostCtx->Rsp;
            uint64_t LocalGprs[16] = {};
            for (int R = 0; R < 16; ++R) {
                LocalGprs[R] = *Gprs[R];
            }
            uint64_t EpRsp = HostCtx->Rsp;
            uint64_t RetRip = 0;
            uint64_t CallerRsp = 0;
            if (SehDetail::TryUnwindEpilogV2(Uc, HostImageBase, ModSize, CurRf, Unw,
                    RvaInFunc, EpRsp, LocalGprs, &RetRip, &CallerRsp)) {
                for (int R = 0; R < 16; ++R) {
                    *Gprs[R] = LocalGprs[R];
                }
                HostCtx->Rip = RetRip;
                HostCtx->Rsp = CallerRsp;
                if (HostEstFrame) *HostEstFrame = SavedEstFrame;
                return nullptr;
            }
        }

        uint32_t PrologOff = (ChainDepth > 0)
            ? (uint32_t)Unw->SizeOfProlog
            : ((RvaInFunc >= CurRf->BeginAddress) ? (RvaInFunc - CurRf->BeginAddress) : (uint32_t)Unw->SizeOfProlog);
        if (ChainDepth == 0) {
            InPrimaryProlog = (PrologOff < (uint32_t)Unw->SizeOfProlog);
        }

        bool HasExecutedSetFpReg = false;
        if (FrameReg != 0) {
            if (PrologOff >= Unw->SizeOfProlog) {
                HasExecutedSetFpReg = true;
            } else {
                uint32_t ScanIdx = 0;
                while (ScanIdx < Unw->CountOfCodes) {
                    const UNWIND_CODE& Sc = Codes[ScanIdx];
                    uint32_t Slots = 1;
                    if (Sc.UnwindOp == UWOP_ALLOC_LARGE) Slots = (Sc.OpInfo == 0) ? 2u : 3u;
                    else if (Sc.UnwindOp == UWOP_SAVE_NONVOL || Sc.UnwindOp == UWOP_SAVE_XMM128) Slots = 2u;
                    else if (Sc.UnwindOp == UWOP_SAVE_NONVOL_FAR || Sc.UnwindOp == UWOP_SAVE_XMM128_FAR) Slots = 3u;
                    if (ScanIdx + Slots > Unw->CountOfCodes) {
                        break;
                    }
                    if (Sc.UnwindOp == UWOP_SET_FPREG && PrologOff >= Sc.CodeOffset) {
                        HasExecutedSetFpReg = true;
                        break;
                    }
                    ScanIdx += Slots;
                }
            }
        }

        uint64_t CurEstFrame = (FrameReg != 0 && HasExecutedSetFpReg)
            ? (*Gprs[FrameReg] - FrameOffset)
            : HostCtx->Rsp;
        EstFrame = CurEstFrame;

        uint32_t I = 0;
        while (I < Unw->CountOfCodes) {
            const UNWIND_CODE& C = Codes[I];
            bool ExecuteOp = (PrologOff >= C.CodeOffset);
            switch (C.UnwindOp) {
            case UWOP_PUSH_NONVOL:
                if (ExecuteOp) {
                    uint64_t SlotUc = HostCtx->Rsp;
                    ReadGuestQwordForUnwind(Uc, SlotUc, *Gprs[C.OpInfo]);
                    if (HostCtxPtrs) HostCtxPtrs->IntegerContext[C.OpInfo & 0x0F] = SlotUc;
                    HostCtx->Rsp += 8;
                }
                I += 1;
                break;
            case UWOP_ALLOC_LARGE: {
                uint64_t AllocSz = 0;
                if (C.OpInfo == 0) {
                    if (I + 2u > Unw->CountOfCodes) { I = Unw->CountOfCodes; break; }
                    uint16_t Raw = 0;
                    memcpy(&Raw, &Codes[I + 1], sizeof(Raw));
                    AllocSz = (uint64_t)Raw * 8ULL;
                    I += 2;
                } else {
                    if (I + 3u > Unw->CountOfCodes) { I = Unw->CountOfCodes; break; }
                    uint32_t Raw = 0;
                    memcpy(&Raw, &Codes[I + 1], sizeof(Raw));
                    AllocSz = Raw;
                    I += 3;
                }
                if (ExecuteOp) HostCtx->Rsp += AllocSz;
                break;
            }
            case UWOP_ALLOC_SMALL:
                if (ExecuteOp) HostCtx->Rsp += (uint64_t)C.OpInfo * 8ULL + 8ULL;
                I += 1;
                break;
            case UWOP_SET_FPREG:
                if (ExecuteOp && FrameReg != 0) {
                    HostCtx->Rsp = *Gprs[FrameReg] - FrameOffset;
                }
                I += 1;
                break;
            case UWOP_SAVE_NONVOL: {
                if (I + 2u > Unw->CountOfCodes) { I = Unw->CountOfCodes; break; }
                uint16_t Raw = 0;
                memcpy(&Raw, &Codes[I + 1], sizeof(Raw));
                uint64_t Off = (uint64_t)Raw * 8ULL;
                if (ExecuteOp) {
                    uint64_t SlotUc = CurEstFrame + Off;
                    ReadGuestQwordForUnwind(Uc, SlotUc, *Gprs[C.OpInfo]);
                    if (HostCtxPtrs) HostCtxPtrs->IntegerContext[C.OpInfo & 0x0F] = SlotUc;
                }
                I += 2;
                break;
            }
            case UWOP_SAVE_NONVOL_FAR: {
                if (I + 3u > Unw->CountOfCodes) { I = Unw->CountOfCodes; break; }
                uint32_t Off = 0;
                memcpy(&Off, &Codes[I + 1], sizeof(Off));
                if (ExecuteOp) {
                    uint64_t SlotUc = CurEstFrame + Off;
                    ReadGuestQwordForUnwind(Uc, SlotUc, *Gprs[C.OpInfo]);
                    if (HostCtxPtrs) HostCtxPtrs->IntegerContext[C.OpInfo & 0x0F] = SlotUc;
                }
                I += 3;
                break;
            }
            case UWOP_SAVE_XMM128: {
                if (I + 2u > Unw->CountOfCodes) { I = Unw->CountOfCodes; break; }
                uint16_t Raw = 0;
                memcpy(&Raw, &Codes[I + 1], sizeof(Raw));
                uint64_t Off = (uint64_t)Raw * 16ULL;
                if (ExecuteOp) {
                    uint64_t SlotUc = CurEstFrame + Off;
                    UnicornMem::ReadGuestBytes(Uc, SlotUc, Xmms[C.OpInfo], 16);
                    if (HostCtxPtrs) HostCtxPtrs->FloatingContext[C.OpInfo & 0x0F] = SlotUc;
                }
                I += 2;
                break;
            }
            case UWOP_SAVE_XMM128_FAR: {
                if (I + 3u > Unw->CountOfCodes) { I = Unw->CountOfCodes; break; }
                uint32_t Off = 0;
                memcpy(&Off, &Codes[I + 1], sizeof(Off));
                if (ExecuteOp) {
                    uint64_t SlotUc = CurEstFrame + Off;
                    UnicornMem::ReadGuestBytes(Uc, SlotUc, Xmms[C.OpInfo], 16);
                    if (HostCtxPtrs) HostCtxPtrs->FloatingContext[C.OpInfo & 0x0F] = SlotUc;
                }
                I += 3;
                break;
            }
            case UWOP_PUSH_MACHFRAME: {
                if (ExecuteOp) {
                    if (C.OpInfo == 1) HostCtx->Rsp += 8;
                    ReadGuestQwordForUnwind(Uc, HostCtx->Rsp + 0x00, HostCtx->Rip);
                    uint64_t NewRsp = 0;
                    ReadGuestQwordForUnwind(Uc, HostCtx->Rsp + 0x18, NewRsp);
                    HostCtx->Rsp = NewRsp;
                    if (HostEstFrame) *HostEstFrame = EstFrame;
                    return nullptr;
                }
                I += 1;
                break;
            }
            default:
                I += 1;
                break;
            }
        }

        if (Flags & UNW_FLAG_CHAININFO) {
            CurRf = (const RUNTIME_FUNCTION_ENTRY*)((const uint8_t*)Codes + (uint64_t)AlignedCodes * sizeof(UNWIND_CODE));
            continue;
        }
        break;
    }

    if (HostEstFrame) *HostEstFrame = EstFrame;

    uint64_t RetRip = 0;
    ReadGuestQwordForUnwind(Uc, HostCtx->Rsp, RetRip);
    HostCtx->Rip = RetRip;
    HostCtx->Rsp += 8;

    if (RootUnw && !InPrimaryProlog && HandlerType != 0) {
        uint8_t RootFlags = (RootUnw->VersionFlags >> 3) & 0x1F;
        if ((RootFlags & (UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER)) &&
            ((RootFlags & (uint8_t)HandlerType) != 0)) {
            const uint8_t* AfterCodes = (const uint8_t*)RootUnw + sizeof(UNWIND_INFO_HEADER) +
                (uint64_t)RootAlignedCodes * sizeof(UNWIND_CODE);
            if (AfterCodes >= HostImageBase &&
                (uint64_t)(AfterCodes - HostImageBase) + sizeof(uint32_t) <= ModSize) {
                uint32_t HandlerRva = 0;
                memcpy(&HandlerRva, AfterCodes, sizeof(HandlerRva));
                if (HostHd) {
                    uint64_t HdOffset = (uint64_t)((AfterCodes + sizeof(uint32_t)) - HostImageBase);
                    *HostHd = (PVOID)(ImageBase + HdOffset);
                }
                return (PVOID)(ImageBase + HandlerRva);
            }
        }
    }

    return nullptr;
}

void h_RtlCaptureContext(PCONTEXT ContextRecord) {
    auto HostCtx = ContextRecord ? UcPtr(ContextRecord) : nullptr;
    if (!HostCtx) return;
    memset(HostCtx, 0, sizeof(CONTEXT));
    HostCtx->ContextFlags = CONTEXT_FULL;

    uc_engine* Uc = GetActiveEngineForMisc();
    if (!Uc) return;

    uc_reg_read(Uc, UC_X86_REG_RAX, &HostCtx->Rax);
    uc_reg_read(Uc, UC_X86_REG_RCX, &HostCtx->Rcx);
    uc_reg_read(Uc, UC_X86_REG_RDX, &HostCtx->Rdx);
    uc_reg_read(Uc, UC_X86_REG_RBX, &HostCtx->Rbx);
    uc_reg_read(Uc, UC_X86_REG_RBP, &HostCtx->Rbp);
    uc_reg_read(Uc, UC_X86_REG_RSI, &HostCtx->Rsi);
    uc_reg_read(Uc, UC_X86_REG_RDI, &HostCtx->Rdi);
    uc_reg_read(Uc, UC_X86_REG_R8,  &HostCtx->R8);
    uc_reg_read(Uc, UC_X86_REG_R9,  &HostCtx->R9);
    uc_reg_read(Uc, UC_X86_REG_R10, &HostCtx->R10);
    uc_reg_read(Uc, UC_X86_REG_R11, &HostCtx->R11);
    uc_reg_read(Uc, UC_X86_REG_R12, &HostCtx->R12);
    uc_reg_read(Uc, UC_X86_REG_R13, &HostCtx->R13);
    uc_reg_read(Uc, UC_X86_REG_R14, &HostCtx->R14);
    uc_reg_read(Uc, UC_X86_REG_R15, &HostCtx->R15);

    uint64_t GuestRsp = 0, Eflags = 0;
    uc_reg_read(Uc, UC_X86_REG_RSP, &GuestRsp);
    uc_reg_read(Uc, UC_X86_REG_EFLAGS, &Eflags);
    HostCtx->EFlags = (DWORD)Eflags;

    uint64_t CallerRip = 0;
    if (ReadGuestQwordForUnwind(Uc, GuestRsp, CallerRip)) {
        HostCtx->Rip = CallerRip;
        HostCtx->Rsp = GuestRsp + 8;
    } else {
        uc_reg_read(Uc, UC_X86_REG_RIP, &HostCtx->Rip);
        HostCtx->Rsp = GuestRsp;
    }

    uint16_t Seg = 0;
    if (uc_reg_read(Uc, UC_X86_REG_CS, &Seg) == UC_ERR_OK) HostCtx->SegCs = Seg;
    if (uc_reg_read(Uc, UC_X86_REG_DS, &Seg) == UC_ERR_OK) HostCtx->SegDs = Seg;
    if (uc_reg_read(Uc, UC_X86_REG_ES, &Seg) == UC_ERR_OK) HostCtx->SegEs = Seg;
    if (uc_reg_read(Uc, UC_X86_REG_FS, &Seg) == UC_ERR_OK) HostCtx->SegFs = Seg;
    if (uc_reg_read(Uc, UC_X86_REG_GS, &Seg) == UC_ERR_OK) HostCtx->SegGs = Seg;
    if (uc_reg_read(Uc, UC_X86_REG_SS, &Seg) == UC_ERR_OK) HostCtx->SegSs = Seg;

    uint32_t MxCsr = 0x1F80;
    if (uc_reg_read(Uc, UC_X86_REG_MXCSR, &MxCsr) == UC_ERR_OK) HostCtx->MxCsr = MxCsr;

    M128A* Xmms[16] = {
        &HostCtx->Xmm0,  &HostCtx->Xmm1,  &HostCtx->Xmm2,  &HostCtx->Xmm3,
        &HostCtx->Xmm4,  &HostCtx->Xmm5,  &HostCtx->Xmm6,  &HostCtx->Xmm7,
        &HostCtx->Xmm8,  &HostCtx->Xmm9,  &HostCtx->Xmm10, &HostCtx->Xmm11,
        &HostCtx->Xmm12, &HostCtx->Xmm13, &HostCtx->Xmm14, &HostCtx->Xmm15
    };
    for (int I = 0; I < 16; ++I) {
        uc_reg_read(Uc, UC_X86_REG_XMM0 + I, Xmms[I]);
    }
}

NTSTATUS h_RtlGUIDFromString(PUNICODE_STRING GuidString, GUID* Guid) {
    auto HostStr = GuidString ? UcPtr(GuidString) : nullptr;
    if (!HostStr || !Guid)
        return STATUS_INVALID_PARAMETER;
    UNICODE_STRING LocalStr = *HostStr;
    LocalStr.Buffer = LocalStr.Buffer ? UcPtr(LocalStr.Buffer) : nullptr;
    GUID LocalGuid = {};
    auto HostGuid = UcPtrSafe(Guid, LocalGuid);
    if (!HostGuid) return STATUS_INVALID_PARAMETER;
    NTSTATUS Status = (NTSTATUS)__NtRoutine("RtlGUIDFromString", &LocalStr, HostGuid);
    if (HostGuid == &LocalGuid && Status >= 0) {
        if (auto* Uc = GetActiveEngineForMisc()) {
            uc_mem_write(Uc, (uint64_t)Guid, &LocalGuid, sizeof(GUID));
        }
    }
    return Status;
}

NTSTATUS h_RtlStringFromGUID(GUID* Guid, PUNICODE_STRING GuidString) {
    GUID LocalGuid = {};
    auto HostGuid = Guid ? UcPtrSafe(Guid, LocalGuid) : nullptr;
    auto HostStr = GuidString ? UcPtr(GuidString) : nullptr;
    if (!HostGuid || !HostStr)
        return STATUS_INVALID_PARAMETER;

    uc_engine* Uc = GetActiveEngineForMisc();
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, 80, 'diuG');
    auto* BufHost = (wchar_t*)UnicornMem::UcToHost(BufUc);
    if (!BufUc || !BufHost)
        return (NTSTATUS)0xC0000017;

    swprintf_s(BufHost, 40, L"{%08lx-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
        HostGuid->Data1, HostGuid->Data2, HostGuid->Data3,
        HostGuid->Data4[0], HostGuid->Data4[1], HostGuid->Data4[2], HostGuid->Data4[3],
        HostGuid->Data4[4], HostGuid->Data4[5], HostGuid->Data4[6], HostGuid->Data4[7]);

    USHORT ByteLen = (USHORT)(wcslen(BufHost) * sizeof(wchar_t));
    HostStr->Buffer = (PWSTR)BufUc;
    HostStr->Length = ByteLen;
    HostStr->MaximumLength = (USHORT)(ByteLen + sizeof(wchar_t));
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlCreateAcl(PACL Acl, ULONG AclLength, ULONG AclRevision) {
    auto HostAcl = (PACL)UnicornMem::UcToHost((uint64_t)Acl);
    if (!HostAcl || AclLength < sizeof(ACL)) return STATUS_INVALID_PARAMETER;
    return (NTSTATUS)__NtRoutine("RtlCreateAcl", HostAcl, AclLength, AclRevision);
}

NTSTATUS h_RtlAddAccessAllowedAce(PACL Acl, ULONG AceRevision, ACCESS_MASK AccessMask, PSID Sid) {
    auto HostAcl = (PACL)UnicornMem::UcToHost((uint64_t)Acl);
    auto HostSid = (PSID)UnicornMem::UcToHost((uint64_t)Sid);
    if (!HostAcl || !HostSid) return STATUS_INVALID_PARAMETER;
    return (NTSTATUS)__NtRoutine("RtlAddAccessAllowedAce", HostAcl, AceRevision, AccessMask, HostSid);
}

NTSTATUS h_RtlAddAccessAllowedAceEx(PACL Acl, ULONG AceRevision, ULONG AceFlags, ACCESS_MASK AccessMask, PSID Sid) {
    auto HostAcl = (PACL)UnicornMem::UcToHost((uint64_t)Acl);
    auto HostSid = (PSID)UnicornMem::UcToHost((uint64_t)Sid);
    if (!HostAcl || !HostSid) return STATUS_INVALID_PARAMETER;
    return (NTSTATUS)__NtRoutine("RtlAddAccessAllowedAceEx", HostAcl, AceRevision, AceFlags, AccessMask, HostSid);
}

NTSTATUS h_RtlCreateSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, ULONG Revision) {
    auto HostSd = (PSECURITY_DESCRIPTOR)UnicornMem::UcToHost((uint64_t)SecurityDescriptor);
    if (!HostSd) return STATUS_INVALID_PARAMETER;
    return (NTSTATUS)__NtRoutine("RtlCreateSecurityDescriptor", HostSd, Revision);
}

NTSTATUS h_RtlSetDaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN DaclPresent, PACL Dacl, BOOLEAN DaclDefaulted) {
    auto HostSd = (SECURITY_DESCRIPTOR*)UnicornMem::UcToHost((uint64_t)SecurityDescriptor);
    if (!HostSd || HostSd->Revision != SECURITY_DESCRIPTOR_REVISION) return STATUS_INVALID_PARAMETER;
    if (HostSd->Control & SE_SELF_RELATIVE) return STATUS_BAD_DESCRIPTOR_FORMAT;
    HostSd->Control &= ~(SE_DACL_PRESENT | SE_DACL_DEFAULTED);
    if (DaclPresent) {
        HostSd->Control |= SE_DACL_PRESENT;
        if (DaclDefaulted) HostSd->Control |= SE_DACL_DEFAULTED;
        HostSd->Dacl = Dacl;
    } else {
        HostSd->Dacl = nullptr;
    }
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlSetOwnerSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID Owner, BOOLEAN OwnerDefaulted) {
    auto HostSd = (SECURITY_DESCRIPTOR*)UnicornMem::UcToHost((uint64_t)SecurityDescriptor);
    if (!HostSd || HostSd->Revision != SECURITY_DESCRIPTOR_REVISION) return STATUS_INVALID_PARAMETER;
    if (HostSd->Control & SE_SELF_RELATIVE) return STATUS_BAD_DESCRIPTOR_FORMAT;
    HostSd->Owner = Owner;
    if (OwnerDefaulted) HostSd->Control |= SE_OWNER_DEFAULTED;
    else HostSd->Control &= ~SE_OWNER_DEFAULTED;
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlSetGroupSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, PSID Group, BOOLEAN GroupDefaulted) {
    auto HostSd = (SECURITY_DESCRIPTOR*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    if (!HostSd || HostSd->Revision != SECURITY_DESCRIPTOR_REVISION) return HostSd ? STATUS_UNKNOWN_REVISION : STATUS_INVALID_PARAMETER;
    if (HostSd->Control & SE_SELF_RELATIVE) return STATUS_INVALID_SECURITY_DESCR;
    HostSd->Group = Group;
    if (GroupDefaulted) HostSd->Control |= SE_GROUP_DEFAULTED;
    else HostSd->Control &= ~SE_GROUP_DEFAULTED;
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlSetSaclSecurityDescriptor(PSECURITY_DESCRIPTOR SecurityDescriptor, BOOLEAN SaclPresent, PACL Sacl, BOOLEAN SaclDefaulted) {
    auto HostSd = (SECURITY_DESCRIPTOR*)UnicornMem::ResolveGuestToHost((uint64_t)SecurityDescriptor);
    if (!HostSd || HostSd->Revision != SECURITY_DESCRIPTOR_REVISION) return HostSd ? STATUS_UNKNOWN_REVISION : STATUS_INVALID_PARAMETER;
    if (HostSd->Control & SE_SELF_RELATIVE) return STATUS_INVALID_SECURITY_DESCR;
    HostSd->Control &= ~(SE_SACL_PRESENT | SE_SACL_DEFAULTED);
    if (SaclPresent) {
        HostSd->Control |= SE_SACL_PRESENT;
        if (SaclDefaulted) HostSd->Control |= SE_SACL_DEFAULTED;
        HostSd->Sacl = Sacl;
    } else {
        HostSd->Sacl = nullptr;
    }
    return STATUS_SUCCESS;
}

void* h_RtlCopyMemory(void* Destination, const void* Source, size_t Length) {
    if (!Destination || !Source || Length == 0) return Destination;
    auto* Uc = GetActiveEngineForMisc();
    std::vector<uint8_t> Tmp(Length);
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Source, Tmp.data(), Length))
        return Destination;
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)Destination, Tmp.data(), Length);
    return Destination;
}

void* h_RtlMoveMemory(void* Destination, const void* Source, size_t Length) {
    return h_RtlCopyMemory(Destination, Source, Length);
}

void h_RtlZeroMemory(void* Destination, size_t Length) {
    h_RtlFillMemory(Destination, Length, 0);
}

void* h_RtlSecureZeroMemory(void* Destination, size_t Length) {
    h_RtlFillMemory(Destination, Length, 0);
    return Destination;
}

void h_RtlFillMemory(void* Destination, size_t Length, int Fill) {
    if (!Destination || Length == 0) return;
    std::vector<uint8_t> Tmp(Length, (uint8_t)Fill);
    UnicornMem::WriteGuestBytes(GetActiveEngineForMisc(), (uint64_t)Destination, Tmp.data(), Length);
}

size_t h_RtlCompareMemory(const void* Source1, const void* Source2, size_t Length) {
    if (Length == 0 || !Source1 || !Source2) return 0;
    auto* Uc = GetActiveEngineForMisc();
    std::vector<uint8_t> B1(Length), B2(Length);
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Source1, B1.data(), Length)) return 0;
    if (!UnicornMem::ReadGuestBytes(Uc, (uint64_t)Source2, B2.data(), Length)) return 0;
    size_t Matched = 0;
    while (Matched < Length && B1[Matched] == B2[Matched])
        ++Matched;
    return Matched;
}

int h_memcmp(const void* Buf1, const void* Buf2, size_t Size) {
    if (Size == 0) return 0;
    auto* Uc = GetActiveEngineForMisc();
    std::vector<uint8_t> B1(Size), B2(Size);
    bool Ok1 = Buf1 && UnicornMem::ReadGuestBytes(Uc, (uint64_t)Buf1, B1.data(), Size);
    bool Ok2 = Buf2 && UnicornMem::ReadGuestBytes(Uc, (uint64_t)Buf2, B2.data(), Size);
    if (!Ok1 || !Ok2) return (Ok1 == Ok2) ? 0 : (Ok1 ? 1 : -1);
    return memcmp(B1.data(), B2.data(), Size);
}

BOOLEAN h_RtlEqualMemory(const void* Source1, const void* Source2, size_t Length) {
    return h_memcmp(Source1, Source2, Length) == 0 ? TRUE : FALSE;
}

BOOLEAN h_RtlValidSid(PSID Sid) {
    auto* HostSid = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Sid);
    if (!HostSid) return FALSE;
    return (HostSid[0] == SID_REVISION && HostSid[1] <= SID_MAX_SUB_AUTHORITIES) ? TRUE : FALSE;
}

ULONG h_RtlLengthRequiredSid(ULONG SubAuthorityCount) {
    return (ULONG)(8u + 4u * SubAuthorityCount);
}

ULONG h_RtlLengthSid(PSID Sid) {
    auto* HostSid = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Sid);
    if (!HostSid) return 0;
    return h_RtlLengthRequiredSid(HostSid[1]);
}

NTSTATUS h_RtlInitializeSid(PSID Sid, PSID_IDENTIFIER_AUTHORITY IdentifierAuthority, UCHAR SubAuthorityCount) {
    if (SubAuthorityCount > SID_MAX_SUB_AUTHORITIES)
        return STATUS_INVALID_PARAMETER;
    auto* HostSid = (uint8_t*)UnicornMem::UcToHost((uint64_t)Sid);
    auto* HostAuth = (const SID_IDENTIFIER_AUTHORITY*)UnicornMem::UcToHost((uint64_t)IdentifierAuthority);
    if (!HostSid || !HostAuth)
        return STATUS_INVALID_PARAMETER;
    HostSid[0] = SID_REVISION;
    HostSid[1] = SubAuthorityCount;
    memcpy(HostSid + 2, HostAuth->Value, 6);
    memset(HostSid + 8, 0, 4u * SubAuthorityCount);
    return STATUS_SUCCESS;
}

PULONG h_RtlSubAuthoritySid(PSID Sid, ULONG SubAuthority) {
    if (!Sid) return nullptr;
    return (PULONG)((uint64_t)Sid + 8ULL + 4ULL * SubAuthority);
}

PUCHAR h_RtlSubAuthorityCountSid(PSID Sid) {
    if (!Sid) return nullptr;
    return (PUCHAR)((uint64_t)Sid + 1ULL);
}

BOOLEAN h_RtlEqualSid(PSID Sid1, PSID Sid2) {
    auto* H1 = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Sid1);
    auto* H2 = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Sid2);
    if (!H1 || !H2) return FALSE;
    if (H1[0] != H2[0] || H1[1] != H2[1]) return FALSE;
    ULONG Len = h_RtlLengthRequiredSid(H1[1]);
    return memcmp(H1, H2, Len) == 0 ? TRUE : FALSE;
}

NTSTATUS h_RtlCopySid(ULONG DestinationSidLength, PSID DestinationSid, PSID SourceSid) {
    auto* HostDst = (uint8_t*)UnicornMem::UcToHost((uint64_t)DestinationSid);
    auto* HostSrc = (const uint8_t*)UnicornMem::UcToHost((uint64_t)SourceSid);
    if (!HostDst || !HostSrc) return STATUS_INVALID_PARAMETER;
    ULONG Len = h_RtlLengthRequiredSid(HostSrc[1]);
    if (DestinationSidLength < Len)
        return (NTSTATUS)0xC0000023; // STATUS_BUFFER_TOO_SMALL
    memcpy(HostDst, HostSrc, Len);
    return STATUS_SUCCESS;
}

NTSTATUS h_RtlConvertSidToUnicodeString(PUNICODE_STRING UnicodeString, PSID Sid, BOOLEAN AllocateDestinationString) {
    auto* HostUs = UnicodeString ? UcPtr(UnicodeString) : nullptr;
    auto* HostSid = (const uint8_t*)UnicornMem::UcToHost((uint64_t)Sid);
    if (!HostUs || !HostSid || HostSid[0] != SID_REVISION || HostSid[1] > SID_MAX_SUB_AUTHORITIES)
        return STATUS_INVALID_SID;

    uint64_t AuthVal = 0;
    for (int I = 0; I < 6; ++I)
        AuthVal = (AuthVal << 8) | HostSid[2 + I];

    wchar_t Tmp[256] = {};
    int Off = swprintf_s(Tmp, L"S-%u-%llu", (unsigned)HostSid[0], (unsigned long long)AuthVal);
    for (uint8_t I = 0; I < HostSid[1] && Off > 0 && Off < 240; ++I) {
        uint32_t Sub = *(const uint32_t*)(HostSid + 8 + 4 * I);
        int Added = swprintf_s(Tmp + Off, 256 - Off, L"-%lu", (unsigned long)Sub);
        if (Added > 0) Off += Added;
    }

    USHORT ByteLen = (USHORT)(wcslen(Tmp) * sizeof(wchar_t));
    USHORT ReqMax = (USHORT)(ByteLen + sizeof(wchar_t));
    wchar_t* DstHost = nullptr;
    if (AllocateDestinationString) {
        uint64_t PoolUc = UnicornMem::AllocatePoolWithTag(GetActiveEngineForMisc(), ReqMax, 'diSR');
        if (!PoolUc) return (NTSTATUS)0xC0000017;
        DstHost = (wchar_t*)UnicornMem::UcToHost(PoolUc);
        HostUs->Buffer = (PWSTR)PoolUc;
        HostUs->MaximumLength = ReqMax;
    } else {
        if (HostUs->MaximumLength < ReqMax) return (NTSTATUS)0x80000005;
        DstHost = HostUs->Buffer ? UcPtr(HostUs->Buffer) : nullptr;
    }
    if (!DstHost) return STATUS_INVALID_PARAMETER;
    memcpy(DstHost, Tmp, ReqMax);
    HostUs->Length = ByteLen;
    return STATUS_SUCCESS;
}

PVOID h_RtlPcToFileHeader(PVOID PcValue, PVOID* BaseOfImage) {
    uc_engine* Uc = GetActiveEngineForMisc();
    const uint64_t Pc = (uint64_t)PcValue;
    uint64_t FoundBase = 0;

    if (Pc != 0) {
        uint64_t DrvSize = (uint64_t)drvObj.DriverSize;
        if (DrvSize == 0) {
            if (auto* DrvHost = (_DRIVER_OBJECT*)UnicornMem::UcToHost(DRIVER_OBJ_BASE_UC)) {
                DrvSize = (uint64_t)DrvHost->DriverSize;
            }
        }
        if (DrvSize != 0 && Pc >= DRIVER_BASE_UC && Pc < DRIVER_BASE_UC + DrvSize) {
            FoundBase = DRIVER_BASE_UC;
        }
        if (!FoundBase) {
            for (const auto& Mod : UnicornEmu::MappedSysMods) {
                if (Mod.UcBase != 0 && Mod.Size != 0 && Pc >= Mod.UcBase && Pc < Mod.UcBase + Mod.Size) {
                    FoundBase = Mod.UcBase;
                    break;
                }
            }
        }
        if (!FoundBase) {
            const uint64_t Head = (uint64_t)Environment::PsLoadedModuleList;
            if (Head != 0) {
                uint64_t Cur = 0;
                if (UnicornMem::ReadGuestBytes(Uc, Head, &Cur, sizeof(Cur))) {
                    for (int Steps = 0; Steps < 512 && Cur != 0 && Cur != Head; ++Steps) {
                        uint64_t DllBase = 0;
                        uint32_t SizeOfImage = 0;
                        uint64_t Next = 0;
                        if (!UnicornMem::ReadGuestBytes(Uc, Cur + offsetof(_KLDR_DATA_TABLE_ENTRY, DllBase), &DllBase, sizeof(DllBase)) ||
                            !UnicornMem::ReadGuestBytes(Uc, Cur + offsetof(_KLDR_DATA_TABLE_ENTRY, SizeOfImage), &SizeOfImage, sizeof(SizeOfImage)) ||
                            !UnicornMem::ReadGuestBytes(Uc, Cur, &Next, sizeof(Next))) {
                            break;
                        }
                        if (DllBase != 0 && SizeOfImage != 0 && Pc >= DllBase && Pc < DllBase + (uint64_t)SizeOfImage) {
                            FoundBase = DllBase;
                            break;
                        }
                        if (Next == Cur) break;
                        Cur = Next;
                    }
                }
            }
        }
    }

    if (BaseOfImage) {
        UnicornMem::WriteGuestBytes(Uc, (uint64_t)BaseOfImage, &FoundBase, sizeof(FoundBase));
    }
    return (PVOID)FoundBase;
}
