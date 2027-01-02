#pragma once

#include "core/exec/whp_dynload.h"

#include <atomic>
#include <cstddef>
#include <cstdint>
#include <mutex>

namespace KevlarBackend {

// Dedicated GPA region isolated from L2 Windows page tables (kWhpPtPoolBaseGpa = 0x001AD000..+16 MiB)
// and guest RAM (kWhpGuestRamBaseGpa = 0x04000000+). Fits inside one 2 MiB L1 identity PDE.
inline constexpr uint64_t kWhpNestedSvmBaseGpa     = 0x02000000ULL;
inline constexpr uint64_t kWhpNestedSvmRegionSize  = 0x00050000ULL; // 320 KiB
inline constexpr uint64_t kWhpNestedMsrpmOffset    = 0x00003000ULL;
inline constexpr uint64_t kWhpNestedMsrpmSize      = 0x00002000ULL; // 8 KiB
inline constexpr uint64_t kWhpNestedVpAreaOffset   = 0x00010000ULL;
inline constexpr uint64_t kWhpNestedVpAreaStride   = 0x00004000ULL; // 16 KiB per VP
inline constexpr uint32_t kWhpNestedMaxVps         = 16u;

inline constexpr uint64_t kWhpNestedVpVmcbOffset   = 0x0000ULL;
inline constexpr uint64_t kWhpNestedVpHsaveOffset  = 0x1000ULL;
inline constexpr uint64_t kWhpNestedVpStackOffset  = 0x2000ULL;
inline constexpr uint64_t kWhpNestedVpCodeOffset   = 0x3000ULL;
inline constexpr uint64_t kWhpNestedVpStackTopOff  = 0x2F00ULL;

inline constexpr uint16_t kWhpNestedTrapPort       = 0x00E9u;

// Per-VP L1 trampoline layout offsets within the 4 KiB code page.
inline constexpr uint64_t kL1TrampInitTrapOff      = 28ULL; // out 0xE9, al after cold init
inline constexpr uint64_t kL1TrampLoopOff          = 30ULL; // mov eax, <VmcbGpa>; vmrun rax
inline constexpr uint64_t kL1TrampVmexitTrapOff    = 38ULL; // out 0xE9, al after every VMRUN exit

// AMD SVM VMEXIT codes (AMD APM Vol 2 Appendix C).
inline constexpr uint64_t kSvmExitReadCr0          = 0x00ULL;
inline constexpr uint64_t kSvmExitReadCr3          = 0x03ULL;
inline constexpr uint64_t kSvmExitReadCr4          = 0x04ULL;
inline constexpr uint64_t kSvmExitWriteCr0         = 0x10ULL;
inline constexpr uint64_t kSvmExitWriteCr3         = 0x13ULL;
inline constexpr uint64_t kSvmExitWriteCr4         = 0x14ULL;
inline constexpr uint64_t kSvmExitWriteCr8         = 0x18ULL;
inline constexpr uint64_t kSvmExitReadDr0          = 0x20ULL;
inline constexpr uint64_t kSvmExitReadDr7          = 0x27ULL;
inline constexpr uint64_t kSvmExitWriteDr0         = 0x30ULL;
inline constexpr uint64_t kSvmExitWriteDr7         = 0x37ULL;
inline constexpr uint64_t kSvmExitHlt              = 0x78ULL;
inline constexpr uint64_t kSvmExitInvlpg           = 0x79ULL;
inline constexpr uint64_t kSvmExitInvlpga          = 0x7AULL;
inline constexpr uint64_t kSvmExitMsr              = 0x7CULL;
inline constexpr uint64_t kSvmExitVmrun            = 0x80ULL;
inline constexpr uint64_t kSvmExitVmmcall          = 0x81ULL;
inline constexpr uint64_t kSvmExitVmload           = 0x82ULL;
inline constexpr uint64_t kSvmExitVmsave           = 0x83ULL;
inline constexpr uint64_t kSvmExitStgi             = 0x84ULL;
inline constexpr uint64_t kSvmExitClgi             = 0x85ULL;
inline constexpr uint64_t kSvmExitSkinit           = 0x86ULL;
inline constexpr uint64_t kSvmExitNpf              = 0x400ULL;
inline constexpr uint64_t kSvmExitInvalid          = 0xFFFFFFFFFFFFFFFFULL;

// VMCB intercept bits.
inline constexpr uint32_t kSvmInterceptCr0Read     = (1u << 0);
inline constexpr uint32_t kSvmInterceptCr3Read     = (1u << 3);
inline constexpr uint32_t kSvmInterceptCr4Read     = (1u << 4);
inline constexpr uint32_t kSvmInterceptCr0Write    = (1u << 16);
inline constexpr uint32_t kSvmInterceptCr3Write    = (1u << 19);
inline constexpr uint32_t kSvmInterceptCr4Write    = (1u << 20);
inline constexpr uint32_t kSvmInterceptCr8Write    = (1u << 24);
inline constexpr uint32_t kSvmDefaultInterceptCr   =
    kSvmInterceptCr0Read | kSvmInterceptCr3Read | kSvmInterceptCr4Read |
    kSvmInterceptCr0Write | kSvmInterceptCr3Write | kSvmInterceptCr4Write;
inline constexpr uint32_t kSvmDefaultInterceptDr   = 0x00FF00FFu; // DR0..DR7 reads & writes
inline constexpr uint32_t kSvmInterceptMisc1Hlt     = (1u << 24);
inline constexpr uint32_t kSvmInterceptMisc1Invlpg  = (1u << 25);
inline constexpr uint32_t kSvmInterceptMisc1Invlpga = (1u << 26);
inline constexpr uint32_t kSvmInterceptMisc1Msr     = (1u << 28);
inline constexpr uint32_t kSvmDefaultInterceptMisc1 =
    kSvmInterceptMisc1Hlt | kSvmInterceptMisc1Invlpg | kSvmInterceptMisc1Invlpga | kSvmInterceptMisc1Msr;
inline constexpr uint32_t kSvmDefaultInterceptMisc2 =
    (1u << 0) | (1u << 1) | (1u << 2) | (1u << 3) |
    (1u << 4) | (1u << 5) | (1u << 6); // VMRUN..SKINIT (bit 7 is RDTSCP, leave for L0 X64RdtscExit)

inline constexpr uint64_t kSvmEferSvmeBit          = (1ULL << 12);
inline constexpr uint64_t kSvmBaseEferMask         = 0x0D01ULL | kSvmEferSvmeBit;

#pragma pack(push, 1)
struct SvmVmcbSegment {
    uint16_t Selector;
    uint16_t Attrib;
    uint32_t Limit;
    uint64_t Base;
};

struct SvmVmcb {
    // Control area (0x000..0x3FF)
    uint32_t InterceptCr;        // 0x000
    uint32_t InterceptDr;        // 0x004
    uint32_t InterceptExceptions;// 0x008
    uint32_t InterceptMisc1;     // 0x00C
    uint32_t InterceptMisc2;     // 0x010
    uint8_t  Reserved0[0x02C];   // 0x014
    uint64_t IopmBasePa;         // 0x040
    uint64_t MsrpmBasePa;        // 0x048
    uint64_t TscOffset;          // 0x050
    uint32_t GuestAsid;          // 0x058
    uint8_t  TlbControl;         // 0x05C
    uint8_t  Reserved1[0x003];   // 0x05D
    uint8_t  VTpr;               // 0x060 (bits 0..3 = L2 CR8 / V_TPR)
    uint8_t  Reserved1b[0x00F];  // 0x061
    uint64_t ExitCode;           // 0x070
    uint64_t ExitInfo1;          // 0x078
    uint64_t ExitInfo2;          // 0x080
    uint64_t ExitIntInfo;        // 0x088
    uint64_t NpEnable;           // 0x090
    uint8_t  Reserved2a[0x018];  // 0x098
    uint64_t NCr3;               // 0x0B0
    uint8_t  Reserved2b[0x008];  // 0x0B8
    uint32_t VmcbClean;          // 0x0C0
    uint32_t Reserved3;          // 0x0C4
    uint64_t NRip;               // 0x0C8
    uint8_t  GuestBytesLen;      // 0x0D0
    uint8_t  GuestBytes[15];     // 0x0D1
    uint8_t  Reserved4[0x320];   // 0x0E0

    // Save state area (0x400..0xFFF)
    SvmVmcbSegment Es;           // 0x400
    SvmVmcbSegment Cs;           // 0x410
    SvmVmcbSegment Ss;           // 0x420
    SvmVmcbSegment Ds;           // 0x430
    SvmVmcbSegment Fs;           // 0x440
    SvmVmcbSegment Gs;           // 0x450
    SvmVmcbSegment Gdtr;         // 0x460
    SvmVmcbSegment Ldtr;         // 0x470
    SvmVmcbSegment Idtr;         // 0x480
    SvmVmcbSegment Tr;           // 0x490
    uint8_t  Reserved5[0x02B];   // 0x4A0
    uint8_t  Cpl;                // 0x4CB
    uint32_t Reserved6;          // 0x4CC
    uint64_t Efer;               // 0x4D0
    uint8_t  Reserved7[0x070];   // 0x4D8
    uint64_t Cr4;                // 0x548
    uint64_t Cr3;                // 0x550
    uint64_t Cr0;                // 0x558
    uint64_t Dr7;                // 0x560
    uint64_t Dr6;                // 0x568
    uint64_t Rflags;             // 0x570
    uint64_t Rip;                // 0x578
    uint8_t  Reserved8[0x058];   // 0x580
    uint64_t Rsp;                // 0x5D8
    uint8_t  Reserved9[0x018];   // 0x5E0
    uint64_t Rax;                // 0x5F8
    uint8_t  Reserved10[0x040];  // 0x600
    uint64_t Cr2;                // 0x640
    uint8_t  Reserved11[0x020];  // 0x648
    uint64_t GPat;               // 0x668
    uint8_t  Reserved12[0x990];  // 0x670
};
#pragma pack(pop)

static_assert(sizeof(SvmVmcbSegment) == 16, "SvmVmcbSegment must be 16 bytes");
static_assert(offsetof(SvmVmcb, InterceptCr) == 0x000, "InterceptCr offset");
static_assert(offsetof(SvmVmcb, InterceptDr) == 0x004, "InterceptDr offset");
static_assert(offsetof(SvmVmcb, InterceptExceptions) == 0x008, "InterceptExceptions offset");
static_assert(offsetof(SvmVmcb, InterceptMisc1) == 0x00C, "InterceptMisc1 offset");
static_assert(offsetof(SvmVmcb, InterceptMisc2) == 0x010, "InterceptMisc2 offset");
static_assert(offsetof(SvmVmcb, IopmBasePa) == 0x040, "IopmBasePa offset");
static_assert(offsetof(SvmVmcb, MsrpmBasePa) == 0x048, "MsrpmBasePa offset");
static_assert(offsetof(SvmVmcb, GuestAsid) == 0x058, "GuestAsid offset");
static_assert(offsetof(SvmVmcb, TlbControl) == 0x05C, "TlbControl offset");
static_assert(offsetof(SvmVmcb, VTpr) == 0x060, "VTpr offset");
static_assert(offsetof(SvmVmcb, ExitCode) == 0x070, "ExitCode offset");
static_assert(offsetof(SvmVmcb, ExitInfo1) == 0x078, "ExitInfo1 offset");
static_assert(offsetof(SvmVmcb, ExitInfo2) == 0x080, "ExitInfo2 offset");
static_assert(offsetof(SvmVmcb, ExitIntInfo) == 0x088, "ExitIntInfo offset");
static_assert(offsetof(SvmVmcb, NpEnable) == 0x090, "NpEnable offset");
static_assert(offsetof(SvmVmcb, NCr3) == 0x0B0, "NCr3 offset");
static_assert(offsetof(SvmVmcb, VmcbClean) == 0x0C0, "VmcbClean offset");
static_assert(offsetof(SvmVmcb, NRip) == 0x0C8, "NRip offset");
static_assert(offsetof(SvmVmcb, GuestBytesLen) == 0x0D0, "GuestBytesLen offset");
static_assert(offsetof(SvmVmcb, GuestBytes) == 0x0D1, "GuestBytes offset");
static_assert(offsetof(SvmVmcb, Es) == 0x400, "Es offset");
static_assert(offsetof(SvmVmcb, Cs) == 0x410, "Cs offset");
static_assert(offsetof(SvmVmcb, Ss) == 0x420, "Ss offset");
static_assert(offsetof(SvmVmcb, Ds) == 0x430, "Ds offset");
static_assert(offsetof(SvmVmcb, Fs) == 0x440, "Fs offset");
static_assert(offsetof(SvmVmcb, Gs) == 0x450, "Gs offset");
static_assert(offsetof(SvmVmcb, Gdtr) == 0x460, "Gdtr offset");
static_assert(offsetof(SvmVmcb, Ldtr) == 0x470, "Ldtr offset");
static_assert(offsetof(SvmVmcb, Idtr) == 0x480, "Idtr offset");
static_assert(offsetof(SvmVmcb, Tr) == 0x490, "Tr offset");
static_assert(offsetof(SvmVmcb, Cpl) == 0x4CB, "Cpl offset");
static_assert(offsetof(SvmVmcb, Efer) == 0x4D0, "Efer offset");
static_assert(offsetof(SvmVmcb, Cr4) == 0x548, "Cr4 offset");
static_assert(offsetof(SvmVmcb, Cr3) == 0x550, "Cr3 offset");
static_assert(offsetof(SvmVmcb, Cr0) == 0x558, "Cr0 offset");
static_assert(offsetof(SvmVmcb, Dr7) == 0x560, "Dr7 offset");
static_assert(offsetof(SvmVmcb, Dr6) == 0x568, "Dr6 offset");
static_assert(offsetof(SvmVmcb, Rflags) == 0x570, "Rflags offset");
static_assert(offsetof(SvmVmcb, Rip) == 0x578, "Rip offset");
static_assert(offsetof(SvmVmcb, Rsp) == 0x5D8, "Rsp offset");
static_assert(offsetof(SvmVmcb, Rax) == 0x5F8, "Rax offset");
static_assert(offsetof(SvmVmcb, Cr2) == 0x640, "Cr2 offset");
static_assert(offsetof(SvmVmcb, GPat) == 0x668, "GPat offset");
static_assert(sizeof(SvmVmcb) == 0x1000, "SvmVmcb must be 4096 bytes");

// Pure conversion helpers (unit-tested in test_kevlar_unit.cpp).
constexpr uint16_t WhpSegAttrToSvm(uint16_t WhpAttr) noexcept {
    return static_cast<uint16_t>(((WhpAttr >> 4) & 0x0F00u) | (WhpAttr & 0x00FFu));
}

constexpr uint16_t SvmSegAttrToWhp(uint16_t SvmAttr) noexcept {
    return static_cast<uint16_t>(((SvmAttr & 0x0F00u) << 4) | (SvmAttr & 0x00FFu));
}

// AMD DecodeAssists / x86 ModRM GPR ordering: [RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, R8..R15].
WHV_REGISTER_NAME SvmGprIndexToWhpReg(uint8_t SvmIdx) noexcept;
int SvmGprIndexToUcReg(uint8_t SvmIdx) noexcept;
bool IsVmcbOwnedWhpReg(WHV_REGISTER_NAME Name) noexcept;
// Fallback x64 instruction decoder when VMCB ExitInfo1 bit 63 (DecodeAssists) is clear.
bool DecodeSvmMovCrGpr(const uint8_t* Bytes, size_t Len, bool IsWrite, uint8_t& OutSvmGprIdx, uint64_t& OutInsLen) noexcept;

struct NestedVpLayout {
    SvmVmcb* Vmcb = nullptr;
    uint64_t VmcbGpa = 0;
    uint64_t HsaveGpa = 0;
    uint64_t L1StackTop = 0;
    uint64_t L1InitRip = 0;
    uint64_t L1InitTrapRip = 0;
    uint64_t L1LoopRip = 0;
    uint64_t L1VmexitTrapRip = 0;
};

class WhpNestedSvmManager {
public:
    WhpNestedSvmManager() = default;
    ~WhpNestedSvmManager();

    WhpNestedSvmManager(const WhpNestedSvmManager&) = delete;
    WhpNestedSvmManager& operator=(const WhpNestedSvmManager&) = delete;

    bool Initialize(const WhpDynLoad::WhpApi& Api, WHV_PARTITION_HANDLE Part);
    void Shutdown(const WhpDynLoad::WhpApi* Api, WHV_PARTITION_HANDLE Part);
    bool IsInitialized() const noexcept { return BaseMem_ != nullptr; }

    NestedVpLayout GetVpLayout(uint32_t VpIndex) const noexcept;
    bool EnsureVpColdInitialized(
        const WhpDynLoad::WhpApi& Api,
        WHV_PARTITION_HANDLE Part,
        uint32_t VpIndex,
        bool EnableOsxsave);

private:
    void ResetVmcbDefaults(SvmVmcb* Vmcb, uint64_t NCr3Gpa = 0) noexcept;

    uint8_t* BaseMem_ = nullptr;
    std::mutex ColdInitMu_;
    std::atomic<uint32_t> VpColdInitMask_{ 0 };
};

} // namespace KevlarBackend
