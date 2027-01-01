#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace KevlarBackend {

// Bit-compatible with Unicorn UC_PROT_* values.
enum class MemProt : uint32_t {
    None  = 0,
    Read  = 1,
    Write = 2,
    Exec  = 4,
    Rw    = Read | Write,
    Rx    = Read | Exec,
    Rwx   = Read | Write | Exec,
};

inline constexpr uint32_t ToProtMask(MemProt P) noexcept {
    return static_cast<uint32_t>(P);
}

inline constexpr MemProt FromProtMask(uint32_t Mask) noexcept {
    return static_cast<MemProt>(Mask & 0x7u);
}

enum class CpuReg : uint32_t {
    Rax = 0, Rbx, Rcx, Rdx, Rsi, Rdi, Rbp, Rsp,
    R8, R9, R10, R11, R12, R13, R14, R15,
    Rip, Rflags,
    Cr0, Cr2, Cr3, Cr4, Cr8,
    Dr0, Dr1, Dr2, Dr3, Dr4, Dr5, Dr6, Dr7,
    Cs, Ds, Es, Fs, Gs, Ss, Tr, Ldtr,
    FsBase, GsBase, KernelGsBase,
    Efer, Xcr0, MxCsr,
};

struct SegmentReg {
    uint16_t Selector = 0;
    uint16_t Attributes = 0;
    uint32_t Limit = 0;
    uint64_t Base = 0;
};

struct TableReg {
    uint64_t Base = 0;
    uint16_t Limit = 0;
};

struct GuestCpuState {
    std::array<uint64_t, 16> Gpr{};
    uint64_t Rip = 0;
    uint64_t Rflags = 0x202ULL;

    SegmentReg Cs{};
    SegmentReg Ds{};
    SegmentReg Es{};
    SegmentReg Fs{};
    SegmentReg Gs{};
    SegmentReg Ss{};
    SegmentReg Tr{};
    SegmentReg Ldtr{};
    TableReg Gdtr{};
    TableReg Idtr{};

    uint64_t Cr0 = 0x80050033ULL;
    uint64_t Cr2 = 0;
    uint64_t Cr3 = 0x1AD002ULL;
    uint64_t Cr4 = 0x370678ULL;
    uint64_t Cr8 = 0;
    uint8_t Irql = 0;

    std::array<uint64_t, 8> Dr{};
    uint64_t Xcr0 = 0x3ULL;
    uint32_t MxCsr = 0x1F80u;
    uint16_t FpControlWord = 0x037Fu;
    uint16_t FpStatusWord = 0;
    uint16_t FpTagWord = 0xFFFFu;
    uint16_t FpOpcode = 0;

    alignas(16) std::array<std::array<uint8_t, 64>, 32> Zmm{};
    std::array<uint64_t, 8> Opmask{};
    bool HasYmmHigh = false;
    bool HasZmmHigh = false;
    std::vector<uint8_t> RawXsave;

    // Architectural MSRs
    uint64_t Efer = 0xD01ULL;
    uint64_t Star = 0;
    uint64_t Lstar = 0;
    uint64_t Cstar = 0;
    uint64_t Sfmask = 0;
    uint64_t KernelGsBase = 0;
    uint64_t FsBase = 0;
    uint64_t GsBase = 0;
    uint64_t ApicBase = 0;
    uint64_t Pat = 0;
    uint64_t Tsc = 0;
    uint64_t TscAux = 0;
    uint64_t SysenterCs = 0;
    uint64_t SysenterEsp = 0;
    uint64_t SysenterEip = 0;
    std::vector<std::pair<uint32_t, uint64_t>> ExtraMsrs;

    void ResetDefaults() {
        *this = GuestCpuState{};
        Cs.Selector = 0x10;
        Ss.Selector = 0x18;
        Ds.Selector = 0x2B;
        Es.Selector = 0x2B;
        Fs.Selector = 0x53;
        Gs.Selector = 0x2B;
        Tr.Selector = 0x40;
        Ldtr.Selector = 0x00;
    }

    void SetXmm128(size_t Idx, const void* Src16) {
        if (Idx >= 32 || !Src16) return;
        std::memcpy(Zmm[Idx].data(), Src16, 16);
    }

    void GetXmm128(size_t Idx, void* Dst16) const {
        if (Idx >= 32 || !Dst16) return;
        std::memcpy(Dst16, Zmm[Idx].data(), 16);
    }

    void SetYmm256(size_t Idx, const void* Src32) {
        if (Idx >= 32 || !Src32) return;
        std::memcpy(Zmm[Idx].data(), Src32, 32);
        HasYmmHigh = true;
    }

    void GetYmm256(size_t Idx, void* Dst32) const {
        if (Idx >= 32 || !Dst32) return;
        std::memcpy(Dst32, Zmm[Idx].data(), 32);
    }
};

inline std::vector<std::string> DiffGuestCpuState(const GuestCpuState& A, const GuestCpuState& B) {
    std::vector<std::string> Diffs;
    auto CheckU64 = [&](const char* Name, uint64_t Va, uint64_t Vb) {
        if (Va != Vb) {
            char Buf[128] = {};
            std::snprintf(Buf, sizeof(Buf), "%s: 0x%llx != 0x%llx", Name, (unsigned long long)Va, (unsigned long long)Vb);
            Diffs.emplace_back(Buf);
        }
    };

    static const char* const kGprNames[16] = {
        "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15"
    };
    for (size_t I = 0; I < 16; ++I) CheckU64(kGprNames[I], A.Gpr[I], B.Gpr[I]);
    CheckU64("rip", A.Rip, B.Rip);
    CheckU64("rflags", A.Rflags, B.Rflags);
    CheckU64("cr0", A.Cr0, B.Cr0);
    CheckU64("cr2", A.Cr2, B.Cr2);
    CheckU64("cr3", A.Cr3, B.Cr3);
    CheckU64("cr4", A.Cr4, B.Cr4);
    CheckU64("cr8", A.Cr8, B.Cr8);
    CheckU64("irql", A.Irql, B.Irql);
    for (size_t I = 0; I < 8; ++I) {
        char Name[16] = {};
        std::snprintf(Name, sizeof(Name), "dr%zu", I);
        CheckU64(Name, A.Dr[I], B.Dr[I]);
    }
    CheckU64("cs.sel", A.Cs.Selector, B.Cs.Selector);
    CheckU64("ds.sel", A.Ds.Selector, B.Ds.Selector);
    CheckU64("es.sel", A.Es.Selector, B.Es.Selector);
    CheckU64("fs.sel", A.Fs.Selector, B.Fs.Selector);
    CheckU64("gs.sel", A.Gs.Selector, B.Gs.Selector);
    CheckU64("ss.sel", A.Ss.Selector, B.Ss.Selector);
    CheckU64("tr.sel", A.Tr.Selector, B.Tr.Selector);
    CheckU64("ldtr.sel", A.Ldtr.Selector, B.Ldtr.Selector);
    CheckU64("gdtr.base", A.Gdtr.Base, B.Gdtr.Base);
    CheckU64("gdtr.limit", A.Gdtr.Limit, B.Gdtr.Limit);
    CheckU64("idtr.base", A.Idtr.Base, B.Idtr.Base);
    CheckU64("idtr.limit", A.Idtr.Limit, B.Idtr.Limit);
    CheckU64("fs_base", A.FsBase, B.FsBase);
    CheckU64("gs_base", A.GsBase, B.GsBase);
    CheckU64("kernel_gs_base", A.KernelGsBase, B.KernelGsBase);
    CheckU64("efer", A.Efer, B.Efer);
    CheckU64("star", A.Star, B.Star);
    CheckU64("lstar", A.Lstar, B.Lstar);
    CheckU64("cstar", A.Cstar, B.Cstar);
    CheckU64("sfmask", A.Sfmask, B.Sfmask);
    CheckU64("apic_base", A.ApicBase, B.ApicBase);
    CheckU64("pat", A.Pat, B.Pat);
    CheckU64("tsc_aux", A.TscAux, B.TscAux);
    CheckU64("xcr0", A.Xcr0, B.Xcr0);
    CheckU64("mxcsr", A.MxCsr, B.MxCsr);

    const bool CheckYmm = A.HasYmmHigh && B.HasYmmHigh;
    const bool CheckZmm = A.HasZmmHigh && B.HasZmmHigh;
    const size_t VecCount = CheckZmm ? 32u : 16u;
    const size_t VecBytes = CheckZmm ? 64u : (CheckYmm ? 32u : 16u);
    for (size_t I = 0; I < VecCount; ++I) {
        if (std::memcmp(A.Zmm[I].data(), B.Zmm[I].data(), VecBytes) != 0) {
            char Buf[64] = {};
            std::snprintf(Buf, sizeof(Buf), "%s%zu", CheckZmm ? "zmm" : (CheckYmm ? "ymm" : "xmm"), I);
            Diffs.emplace_back(Buf);
        }
    }
    return Diffs;
}

enum class RunExitReason : uint32_t {
    Completed = 0,
    Stopped,
    InsnInvalid,
    MemoryFault,
    Exception,
    IoPort,
    Cpuid,
    MsrAccess,
    Rdtsc,
    SwitchToUnicorn,
    HostCrash,
    Error,
};

// Kept trivially destructible so callers compiled with /EHa can hold it inside __try blocks.
struct RunSliceResult {
    RunExitReason Reason = RunExitReason::Completed;
    uint64_t ExitRip = 0;
    uint32_t RawErrorCode = 0;
    const char* Detail = nullptr;
};
static_assert(std::is_trivially_destructible_v<RunSliceResult>, "RunSliceResult must be trivially destructible for SEH");

class ICpuBackend {
public:
    virtual ~ICpuBackend() = default;

    virtual const char* Name() const noexcept = 0;
    virtual bool ReadReg(CpuReg Reg, uint64_t& OutVal) const = 0;
    virtual bool WriteReg(CpuReg Reg, uint64_t Val) = 0;
    virtual bool ReadGprs(std::array<uint64_t, 16>& Out) const = 0;
    virtual bool WriteGprs(const std::array<uint64_t, 16>& In) = 0;
    virtual bool ReadMem(uint64_t GuestVa, void* OutBuf, size_t Size) const = 0;
    virtual bool WriteMem(uint64_t GuestVa, const void* InBuf, size_t Size) = 0;
    virtual bool MapHostMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot, void* HostPtr) = 0;
    virtual bool UnmapMemory(uint64_t GuestAddr, uint64_t Size) = 0;
    virtual bool ProtectMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot) = 0;
    virtual RunSliceResult RunSlice(uint64_t StartRip, uint64_t UntilRip, uint64_t TimeoutUs, size_t MaxInsns) = 0;
    virtual void Stop() = 0;
    virtual void FlushTlb() = 0;
    virtual bool ExportState(GuestCpuState& Out) const = 0;
    virtual bool ImportState(const GuestCpuState& State) = 0;
    virtual void* NativeHandle() const noexcept = 0;
};

} // namespace KevlarBackend
