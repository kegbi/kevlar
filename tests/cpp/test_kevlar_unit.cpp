#include "host/config/mini_json.h"
#include "core/exec/cpu_backend.h"
#include "core/exec/whp_coverage.h"
#include "core/exec/whp_insn_traps.h"
#include "core/exec/whp_nested_svm.h"
#include "core/exec/whp_dynload.h"
#include "core/memory/dirty_page_tracker.h"
#include "core/io/ioctl_framing_xxtea.h"
#include "core/runtime/subsystem_registry.h"
#include <PEMapper/pefile.h>
#include <PEMapper/pe_view.h>
#include <SymParser/symparser.hpp>
#include <Windows.h>
#include <winternl.h>
#include "include/utils.h"
#include "include/unaligned_io.h"

#include <cstdio>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace {

int gFailures = 0;

void Check(bool Cond, const char* Expr, int Line) {
    if (!Cond) {
        std::fprintf(stderr, "FAIL line %d: %s\n", Line, Expr);
        ++gFailures;
    }
}

#define CHECK(expr) Check((expr), #expr, __LINE__)

void TestMiniJson() {
    MiniJson::Value Root;
    std::string Err;
    const std::string Sample = R"({"name":"kevlar\n\"test\"","u64":"0x1234abcd","flag":true,"arr":[1,2,3],"nested":{"k":-42}})";
    CHECK(MiniJson::Parse(Sample, Root, &Err));
    CHECK(Root.IsObject());
    CHECK(Root.GetString("name") == "kevlar\n\"test\"");
    uint64_t U64 = 0;
    CHECK(Root.TryGetU64Field("u64", U64) && U64 == 0x1234abcdULL);
    bool Found = false;
    CHECK(Root.GetBoolOrInt("flag", false, Found) == true && Found);
    const MiniJson::Value* Arr = Root.Find("arr");
    CHECK(Arr && Arr->IsArray() && Arr->ArrVal.size() == 3);
    const MiniJson::Value* Nested = Root.Find("nested");
    CHECK(Nested && Nested->IsObject() && Nested->Find("k") && Nested->Find("k")->IntVal == -42);

    const std::string Esc = MiniJson::EscapeString("a\"b\\c\nd\te");
    CHECK(Esc == "a\\\"b\\\\c\\nd\\te");
    const std::string Ser = MiniJson::Serialize(Root);
    MiniJson::Value RoundTrip;
    CHECK(MiniJson::Parse(Ser, RoundTrip, &Err));
    CHECK(RoundTrip.GetString("name") == Root.GetString("name"));
    CHECK(RoundTrip.GetU64Or("u64", 0) == 0x1234abcdULL);

    MiniJson::Value Bad;
    CHECK(!MiniJson::Parse("{invalid", Bad, &Err));
    CHECK(!MiniJson::Parse("[1, 2", Bad, &Err));
    CHECK(!MiniJson::Parse("123 trailing", Bad, &Err));
    CHECK(!MiniJson::Parse("\"unterminated", Bad, &Err));
    std::string Deep(128, '[');
    Deep.append(128, ']');
    CHECK(!MiniJson::Parse(Deep, Bad, &Err));
}

void TestXxteaRoundTrip() {
    KevlarIoctlFraming::XxteaSeedConfig Seed{};
    Seed.BufXorSeed = 0x0123456789ABCDEFULL;
    Seed.PidXorSeed = 0xCAFEBABEu;
    Seed.KeyWord3 = 0x13579BDFu;
    uint32_t Key[4] = {};
    KevlarIoctlFraming::DeriveXxteaKey(0xFFFFF80100001000ULL, 0x4242u, Key, Seed);
    CHECK(Key[3] == 0x13579BDFu);

    std::vector<uint32_t> Orig = { 0x11223344u, 0x55667788u, 0x99AABBCCu, 0xDDEEFF00u, 0x12345678u, 0x87654321u };
    std::vector<uint32_t> Buf = Orig;
    KevlarIoctlFraming::XxteaEncryptWords(Buf.data(), (uint32_t)Buf.size(), 16u, Key);
    CHECK(Buf != Orig);
    KevlarIoctlFraming::XxteaDecryptWords(Buf.data(), (uint32_t)Buf.size(), 16u, Key);
    CHECK(Buf == Orig);

    // No-op safety on short/null inputs
    uint32_t Single = 0xDEADBEEFu;
    KevlarIoctlFraming::XxteaEncryptWords(nullptr, 4u, 8u, Key);
    KevlarIoctlFraming::XxteaEncryptWords(&Single, 1u, 8u, Key);
    CHECK(Single == 0xDEADBEEFu);
}

void TestPeMapperAndForwarder() {
    std::string Mod, Exp;
    CHECK(PEFile::ParseForwarderString("KERNEL32.CreateFileW", Mod, Exp));
    CHECK(Mod == "kernel32.dll" || Mod == "KERNEL32.dll" || Mod == "KERNEL32" || Mod == "kernel32");
    CHECK(Exp == "CreateFileW");

    CHECK(PEFile::ParseForwarderString("api-ms-win-core-synch-l1-1-0.InitializeCriticalSection", Mod, Exp));
    CHECK(Exp == "InitializeCriticalSection");

    CHECK(!PEFile::ParseForwarderString("", Mod, Exp));
    CHECK(!PEFile::ParseForwarderString("NoDotHere", Mod, Exp));
    CHECK(!PEFile::ParseForwarderString(".EmptyMod", Mod, Exp));
    CHECK(!PEFile::ParseForwarderString("EmptyExp.", Mod, Exp));

    // Malformed PE bounds checks via temp files
    const auto TmpDir = std::filesystem::temp_directory_path() / "kevlar_cpp_unit_tmp";
    std::filesystem::create_directories(TmpDir);

    const auto BadMz = TmpDir / "bad_mz.sys";
    {
        std::ofstream Out(BadMz, std::ios::binary);
        const char Junk[] = "NOT_A_PE_HEADER";
        Out.write(Junk, sizeof(Junk));
    }
    CHECK(PEFile::Open(BadMz.string(), "bad_mz.sys") == nullptr);

    const auto TruncPe = TmpDir / "trunc_pe.sys";
    {
        std::vector<uint8_t> Buf(0x80, 0);
        Buf[0] = 'M';
        Buf[1] = 'Z';
        uint32_t LfaNew = 0x40;
        std::memcpy(Buf.data() + 0x3C, &LfaNew, sizeof(LfaNew));
        std::memcpy(Buf.data() + 0x40, "PE\0\0", 4);
        std::ofstream Out(TruncPe, std::ios::binary);
        Out.write(reinterpret_cast<const char*>(Buf.data()), (std::streamsize)Buf.size());
    }
    CHECK(PEFile::Open(TruncPe.string(), "trunc_pe.sys") == nullptr);

    std::error_code Ec;
    std::filesystem::remove_all(TmpDir, Ec);
    PEFile::ClearLoadedModules();
}

void TestSymParserMalformedMsf() {
    symparser::SetOfflineMode(true);
    const auto TmpDir = std::filesystem::temp_directory_path() / "kevlar_cpp_sym_tmp";
    std::filesystem::create_directories(TmpDir);
    symparser::SetCacheDir(TmpDir.string());
    symparser::SetCustomPdbCacheDir(TmpDir.string());

    const auto FakeImg = TmpDir / "fake_no_pdb.sys";
    {
        std::ofstream Out(FakeImg, std::ios::binary);
        const char Junk[] = "NOT_A_VALID_MSF_OR_PE";
        Out.write(Junk, sizeof(Junk));
    }
    CHECK(!symparser::find_symbol(FakeImg, (std::ptrdiff_t)0x1000).has_value());
    CHECK(!symparser::find_symbol(FakeImg, std::string_view("NonExistent")).has_value());

    const auto FakePdb = TmpDir / "bad.pdb";
    {
        std::ofstream Out(FakePdb, std::ios::binary);
        const char Header[] = "Microsoft C/C++ MSF 7.00\r\n\x1a" "DS\0\0\0truncated";
        Out.write(Header, sizeof(Header));
    }
    CHECK(!symparser::find_symbol(FakePdb, (std::ptrdiff_t)0x1000).has_value());

    std::error_code Ec;
    std::filesystem::remove_all(TmpDir, Ec);
}

void TestUtilsHelpers() {
    const std::string Ascii = "KevlarUnitTest_123";
    const std::wstring Wide = UtilWidestringFromString(Ascii);
    CHECK(Wide == L"KevlarUnitTest_123");
    CHECK(UtilStringFromWidestring(Wide) == Ascii);

    LIST_ENTRY Head{};
    LIST_ENTRY A{};
    LIST_ENTRY B{};
    LIST_ENTRY C{};
    InitializeListHead(&Head);
    CHECK(IsListEmpty(&Head));
    InsertTailList(&Head, &A);
    InsertTailList(&Head, &B);
    InsertHeadList(&Head, &C);
    CHECK(!IsListEmpty(&Head));
    CHECK(RemoveHeadList(&Head) == &C);
    CHECK(RemoveTailList(&Head) == &B);
    CHECK(RemoveHeadList(&Head) == &A);
    CHECK(IsListEmpty(&Head));
}

std::vector<int> gResetOrder;
void ResetOne() { gResetOrder.push_back(1); }
void ResetTwo() { gResetOrder.push_back(2); }

void TestSubsystemRegistry() {
    SubsystemRegistry::ClearForTest();
    gResetOrder.clear();
    SubsystemRegistry::RegisterReset("one", ResetOne);
    SubsystemRegistry::RegisterReset("two", ResetTwo);
    SubsystemRegistry::RegisterReset("one", ResetOne); // dedup by name
    CHECK(SubsystemRegistry::RegisteredCount() == 2);
    SubsystemRegistry::ResetAll();
    CHECK(gResetOrder.size() == 2);
    CHECK(gResetOrder[0] == 2 && gResetOrder[1] == 1); // LIFO order
    SubsystemRegistry::ClearForTest();
    CHECK(SubsystemRegistry::RegisteredCount() == 0);
}

void TestPeView() {
    std::vector<uint8_t> Bad(0x20, 0);
    PEMapper::PEView Pe{};
    CHECK(!PEMapper::PEView::TryParse(nullptr, 0, Pe));
    CHECK(!PEMapper::PEView::TryParse(Bad.data(), Bad.size(), Pe));

    // Minimal valid PE64 image with 1 section (.text at RVA 0x1000, raw 0x200)
    std::vector<uint8_t> Img(0x400, 0);
    WriteLeAt<uint16_t>(Img.data(), 0x00, IMAGE_DOS_SIGNATURE);
    WriteLeAt<int32_t>(Img.data(), 0x3C, 0x40);
    WriteLeAt<uint32_t>(Img.data(), 0x40, IMAGE_NT_SIGNATURE);
    // IMAGE_FILE_HEADER at 0x44
    WriteLeAt<uint16_t>(Img.data(), 0x44, IMAGE_FILE_MACHINE_AMD64);
    WriteLeAt<uint16_t>(Img.data(), 0x46, 1); // NumberOfSections
    WriteLeAt<uint16_t>(Img.data(), 0x54, sizeof(IMAGE_OPTIONAL_HEADER64));
    // IMAGE_OPTIONAL_HEADER64 at 0x58
    WriteLeAt<uint16_t>(Img.data(), 0x58, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    WriteLeAt<uint32_t>(Img.data(), 0x58 + 0x10, 0x1000u); // AddressOfEntryPoint
    WriteLeAt<uint64_t>(Img.data(), 0x58 + 0x18, 0x140000000ULL); // ImageBase
    WriteLeAt<uint32_t>(Img.data(), 0x58 + 0x38, 0x2000u); // SizeOfImage
    WriteLeAt<uint32_t>(Img.data(), 0x58 + 0x6C, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
    // Section header at 0x58 + sizeof(IMAGE_OPTIONAL_HEADER64) = 0x148
    const size_t SecOff = 0x58 + sizeof(IMAGE_OPTIONAL_HEADER64);
    std::memcpy(Img.data() + SecOff, ".text", 5);
    WriteLeAt<uint32_t>(Img.data(), SecOff + 8, 0x100u);  // VirtualSize
    WriteLeAt<uint32_t>(Img.data(), SecOff + 12, 0x1000u); // VirtualAddress
    WriteLeAt<uint32_t>(Img.data(), SecOff + 16, 0x100u);  // SizeOfRawData
    WriteLeAt<uint32_t>(Img.data(), SecOff + 20, 0x200u);  // PointerToRawData
    WriteLeAt<uint32_t>(Img.data(), SecOff + 36, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ);
    Img[0x210] = 0xCCu;

    CHECK(PEMapper::PEView::TryParse(Img.data(), Img.size(), Pe, false));
    CHECK(Pe.IsPe64);
    CHECK(Pe.ImageBase == 0x140000000ULL);
    CHECK(Pe.EntryPointRva == 0x1000u);
    CHECK(Pe.NumSections == 1);
    size_t FileOff = 0;
    CHECK(Pe.RvaToFileOffset(0x1010u, FileOff) && FileOff == 0x210u);
    const uint8_t* BytePtr = Pe.PtrForRva(0x1010u, 1);
    CHECK(BytePtr && *BytePtr == 0xCCu);
    CHECK(!Pe.RvaToFileOffset(0x9000u, FileOff));

    // Truncated section table must fail
    WriteLeAt<uint16_t>(Img.data(), 0x46, 50);
    CHECK(!PEMapper::PEView::TryParse(Img.data(), Img.size(), Pe, false));
}

void TestUnalignedIo() {
    uint8_t Buf[32] = {};
    WriteLe<uint16_t>(Buf + 1, 0xBEEFu);
    WriteLe<uint32_t>(Buf + 3, 0x12345678u);
    WriteLeAt<uint64_t>(Buf, 7, 0x0102030405060708ULL);
    CHECK(ReadLe<uint16_t>(Buf + 1) == 0xBEEFu);
    CHECK(ReadLe<uint32_t>(Buf + 3) == 0x12345678u);
    CHECK(ReadLeAt<uint64_t>(Buf, 7) == 0x0102030405060708ULL);
    CHECK(Buf[1] == 0xEFu && Buf[2] == 0xBEu);
    CHECK(Buf[3] == 0x78u && Buf[6] == 0x12u);
}

void TestWhpDynLoadAndBackendPolicy() {
    using namespace WhpDynLoad;

    const WhpProbeResult& P1 = Probe();
    const WhpProbeResult& P2 = Probe();
    CHECK(&P1 == &P2);
    CHECK(P1.RequiredExportsTotal == 15);
    CHECK(!P1.Reason.empty());
    CHECK((P1.Available && GetApi() != nullptr) || !P1.Available);

    const std::string Json = FormatProbeJson(P1);
    MiniJson::Value Parsed;
    std::string Err;
    CHECK(MiniJson::Parse(Json, Parsed, &Err) && Parsed.IsObject());
    CHECK(Parsed.Contains("available"));
    CHECK(Parsed.Contains("reason"));
    CHECK(Parsed.Contains("dll_loaded"));
    CHECK(Parsed.Contains("required_exports_resolved"));
    CHECK(Parsed.Contains("supports_rdtsc_exit"));
    CHECK(Parsed.Contains("supports_dirty_page_tracking"));
    CHECK(Parsed.Contains("supports_xsave_state"));
    CHECK(Parsed.Contains("smoke_partition_ok"));
    CHECK(Parsed.GetString("reason") == P1.Reason);
    if (P1.Available) {
        const WhpProbeResult& P3 = ProbeWithSmokePartition();
        CHECK(&P3 == &P1);
        CHECK(P3.SmokePartitionOk);
    }

    BackendMode Mode = BackendMode::Unicorn;
    CHECK(ParseBackendMode("unicorn", Mode) && Mode == BackendMode::Unicorn);
    CHECK(ParseBackendMode("auto", Mode) && Mode == BackendMode::Auto);
    CHECK(ParseBackendMode("whp", Mode) && Mode == BackendMode::Whp);
    CHECK(!ParseBackendMode("", Mode));
    CHECK(!ParseBackendMode("kvm", Mode));
    CHECK(!ParseBackendMode("AUTO", Mode));
    CHECK(std::strcmp(BackendModeName(BackendMode::Unicorn), "unicorn") == 0);
    CHECK(std::strcmp(BackendModeName(BackendMode::Auto), "auto") == 0);
    CHECK(std::strcmp(BackendModeName(BackendMode::Whp), "whp") == 0);

    WhpProbeResult FakeAvail{};
    FakeAvail.Available = true;
    FakeAvail.SupportsRdtscExit = true;
    FakeAvail.Reason = "ok";

    WhpProbeResult FakeNoRdtsc = FakeAvail;
    FakeNoRdtsc.SupportsRdtscExit = false;

    WhpProbeResult FakeUnavail{};
    FakeUnavail.Available = false;
    FakeUnavail.Reason = "hypervisor_not_present";

    // Explicit unicorn keeps FastTcg off unless requested.
    {
        BackendFlagRequirements F{};
        auto S = ResolveBackendSelection(BackendMode::Unicorn, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && !S.EnableFastTcg && S.FallbackReason.empty());
        F.ExplicitFastTcg = true;
        S = ResolveBackendSelection(BackendMode::Unicorn, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && S.EnableFastTcg);
        F.ExplicitNoFastTcg = true;
        S = ResolveBackendSelection(BackendMode::Unicorn, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && !S.EnableFastTcg);
    }

    // Auto fallback enables FastTcg unless explicitly opted out or block-hook flag active.
    {
        BackendFlagRequirements F{};
        auto S = ResolveBackendSelection(BackendMode::Auto, F, FakeAvail, false);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && S.EnableFastTcg && S.FallbackReason == "whp_backend_pending_phase_d");

        F.ExplicitNoFastTcg = true;
        S = ResolveBackendSelection(BackendMode::Auto, F, FakeAvail, false);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && !S.EnableFastTcg);

        F = {};
        S = ResolveBackendSelection(BackendMode::Auto, F, FakeUnavail, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && S.EnableFastTcg && S.FallbackReason == "whp_unavailable:hypervisor_not_present");

        S = ResolveBackendSelection(BackendMode::Auto, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Whp && !S.EnableFastTcg && S.FallbackReason.empty());

        F.Trace = true;
        S = ResolveBackendSelection(BackendMode::Auto, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && !S.EnableFastTcg && S.FallbackReason == "flag_requires_unicorn:--trace");

        F = {};
        F.TimingModel = true;
        S = ResolveBackendSelection(BackendMode::Auto, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Whp);
        S = ResolveBackendSelection(BackendMode::Auto, F, FakeNoRdtsc, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && S.EnableFastTcg && S.FallbackReason == "flag_requires_unicorn:--timing-model");

        F = {};
        F.WatchRvaCount = 5;
        S = ResolveBackendSelection(BackendMode::Auto, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Unicorn && S.EnableFastTcg && S.FallbackReason == "flag_requires_unicorn:--watch-rva");
    }

    // Explicit whp fails fast on incompatible flag, unavailable host, or pending Phase D.
    {
        BackendFlagRequirements F{};
        auto S = ResolveBackendSelection(BackendMode::Whp, F, FakeAvail, false);
        CHECK(!S.Ok && !S.ErrorMessage.empty());

        S = ResolveBackendSelection(BackendMode::Whp, F, FakeUnavail, true);
        CHECK(!S.Ok && S.ErrorMessage.find("unavailable") != std::string::npos);

        S = ResolveBackendSelection(BackendMode::Whp, F, FakeAvail, true);
        CHECK(S.Ok && S.Active == BackendMode::Whp && !S.EnableFastTcg);

        F.Diag = true;
        S = ResolveBackendSelection(BackendMode::Whp, F, FakeAvail, true);
        CHECK(!S.Ok && S.ErrorMessage.find("--diag") != std::string::npos);

        F = {};
        F.Gdb = true;
        S = ResolveBackendSelection(BackendMode::Whp, F, FakeAvail, true);
        CHECK(!S.Ok && S.ErrorMessage.find("--gdb") != std::string::npos);

        F = {};
        F.MaxInsns = true;
        S = ResolveBackendSelection(BackendMode::Whp, F, FakeAvail, true);
        CHECK(!S.Ok && S.ErrorMessage.find("--max-insns") != std::string::npos);
    }
}

void TestGuestCpuStateAndBackendContract() {
    using namespace KevlarBackend;
    static_assert(std::is_trivially_destructible_v<RunSliceResult>, "RunSliceResult must remain SEH-safe");
    CHECK(ToProtMask(MemProt::None) == 0u);
    CHECK(ToProtMask(MemProt::Read) == 1u);
    CHECK(ToProtMask(MemProt::Write) == 2u);
    CHECK(ToProtMask(MemProt::Exec) == 4u);
    CHECK(ToProtMask(MemProt::Rw) == 3u);
    CHECK(ToProtMask(MemProt::Rx) == 5u);
    CHECK(ToProtMask(MemProt::Rwx) == 7u);
    CHECK(FromProtMask(0xFFu) == MemProt::Rwx);

    GuestCpuState A{};
    GuestCpuState B{};
    A.ResetDefaults();
    B.ResetDefaults();
    CHECK(A.Cs.Selector == 0x10 && A.Ss.Selector == 0x18);
    CHECK(A.Ds.Selector == 0x2B && A.Es.Selector == 0x2B && A.Gs.Selector == 0x2B);
    CHECK(A.Fs.Selector == 0x53 && A.Tr.Selector == 0x40 && A.Ldtr.Selector == 0x00);
    CHECK(A.Cr0 == 0x80050033ULL && A.Cr3 == 0x1AD002ULL && A.Cr4 == 0x370678ULL);
    CHECK(A.Efer == 0xD01ULL && A.Xcr0 == 0x3ULL && A.MxCsr == 0x1F80u);
    CHECK(DiffGuestCpuState(A, B).empty());

    // XMM/YMM round-trip and diff detection
    uint8_t XmmIn[16] = {};
    uint8_t XmmOut[16] = {};
    for (int I = 0; I < 16; ++I) XmmIn[I] = static_cast<uint8_t>(0x10 + I);
    A.SetXmm128(3, XmmIn);
    A.GetXmm128(3, XmmOut);
    CHECK(std::memcmp(XmmIn, XmmOut, 16) == 0);
    CHECK(DiffGuestCpuState(A, B).size() == 1);
    B.SetXmm128(3, XmmIn);
    CHECK(DiffGuestCpuState(A, B).empty());

    uint8_t YmmIn[32] = {};
    uint8_t YmmOut[32] = {};
    for (int I = 0; I < 32; ++I) YmmIn[I] = static_cast<uint8_t>(0xA0 + I);
    A.SetYmm256(7, YmmIn);
    A.GetYmm256(7, YmmOut);
    CHECK(A.HasYmmHigh && std::memcmp(YmmIn, YmmOut, 32) == 0);
    B.SetYmm256(7, YmmIn);
    CHECK(DiffGuestCpuState(A, B).empty());
    YmmIn[20] ^= 0xFFu;
    B.SetYmm256(7, YmmIn);
    auto Diffs = DiffGuestCpuState(A, B);
    CHECK(Diffs.size() == 1 && Diffs[0] == "ymm7");

    // Scalar/control/MSR diffs
    B.SetYmm256(7, YmmOut);
    B.Gpr[0] = 0xDEADBEEFULL;
    B.Rip = 0xFFFFF80100001000ULL;
    B.Irql = 2;
    B.Efer = 0xD00ULL;
    B.Xcr0 = 0x7ULL;
    Diffs = DiffGuestCpuState(A, B);
    CHECK(Diffs.size() == 5);
}

void TestDirtyPageTrackerAndForkCache() {
    using namespace KevlarMem;

    std::vector<uint8_t> SpanA(16 * kDirtyPageSize, 0x11u);
    std::vector<uint8_t> SpanB(4 * kDirtyPageSize, 0x22u);
    const uint64_t BaseA = 0xFFFFF80100000000ULL;
    const uint64_t BaseB = 0xFFFFB00000000000ULL;

    DirtyPageTracker T;
    CHECK(T.AddSpan(BaseA, SpanA.size(), SpanA.data(), /*IsExecutable=*/true));
    CHECK(T.AddSpan(BaseB, SpanB.size(), SpanB.data(), /*IsExecutable=*/false));
    CHECK(!T.AddSpan(BaseA + kDirtyPageSize, kDirtyPageSize, SpanA.data(), false)); // overlap rejected
    CHECK(T.GetTrackedPageCount() == 20);
    CHECK(T.GetDirtyPageCount() == 0);

    // Pre-write fork-on-first-write across two pages (including repeated writes).
    T.OnPreWrite(BaseA + 0x100, 16);
    std::memset(SpanA.data() + 0x100, 0xAA, 16);
    T.OnPreWrite(BaseA + 0x200, 8); // same page -> no double-count
    std::memset(SpanA.data() + 0x200, 0xBB, 8);
    T.OnPreWrite(BaseB + kDirtyPageSize + 0x10, 4);
    std::memset(SpanB.data() + kDirtyPageSize + 0x10, 0xCC, 4);

    CHECK(T.GetDirtyPageCount() == 2);
    bool TouchedExec = false;
    CHECK(T.RestoreDirtyPages(&TouchedExec) == 2);
    CHECK(TouchedExec);
    CHECK(T.GetDirtyPageCount() == 0);
    CHECK(SpanA[0x100] == 0x11u && SpanA[0x200] == 0x11u);
    CHECK(SpanB[kDirtyPageSize + 0x10] == 0x22u);

    // Ram_t-style ForkCleanPage override survives multiple restore cycles.
    std::vector<uint8_t> ForkPage(kDirtyPageSize, 0xCCu);
    CHECK(T.ForkCleanPage(BaseA + kDirtyPageSize, ForkPage.data()));
    T.OnPreWrite(BaseA + kDirtyPageSize + 4, 8);
    std::memset(SpanA.data() + kDirtyPageSize + 4, 0x90, 8);
    CHECK(T.RestoreDirtyPages() == 1);
    CHECK(SpanA[kDirtyPageSize + 4] == 0xCCu);
    T.OnPreWrite(BaseA + kDirtyPageSize + 4, 8);
    std::memset(SpanA.data() + kDirtyPageSize + 4, 0x55, 8);
    CHECK(T.RestoreDirtyPages() == 1);
    CHECK(SpanA[kDirtyPageSize + 4] == 0xCCu);
    CHECK(T.RemoveForkedPage(BaseA + kDirtyPageSize));

    // Eager baseline + post-write mark mode (for WHP dirty bitmap / RX->RWX fallback).
    DirtyPageTracker Post;
    std::vector<uint8_t> SpanC(4 * kDirtyPageSize, 0x33u);
    const uint64_t BaseC = 0x0000000010000000ULL;
    CHECK(Post.AddSpan(BaseC, SpanC.size(), SpanC.data(), /*IsExecutable=*/false));
    CHECK(Post.CaptureEagerBaseline());
    SpanC[2 * kDirtyPageSize + 7] = 0xFEu;
    CHECK(Post.MarkDirtyPostWrite(BaseC + 2 * kDirtyPageSize));
    CHECK(!Post.MarkDirtyPostWrite(0x99999000ULL));
    TouchedExec = true;
    CHECK(Post.RestoreDirtyPages(&TouchedExec) == 1);
    CHECK(!TouchedExec);
    CHECK(SpanC[2 * kDirtyPageSize + 7] == 0x33u);
}

void TestWhpNodeCoverage() {
    using namespace KevlarBackend;
    using namespace KevlarMem;

    std::error_code Ec;
    const auto TmpDir = std::filesystem::temp_directory_path() / "kevlar_whp_cov_unit";
    std::filesystem::remove_all(TmpDir, Ec);
    std::filesystem::create_directories(TmpDir, Ec);

    // ParseNodeFile: valid hex/dec + comments, plus invalid line rejection.
    const auto GoodNodes = TmpDir / "nodes_ok.txt";
    {
        std::ofstream Out(GoodNodes);
        Out << "# comment line\n0x1000\n  4112  # decimal 0x1010\n\n0x1020\n";
    }
    std::vector<uint64_t> Parsed;
    std::string Err;
    CHECK(WhpNodeCoverage::ParseNodeFile(GoodNodes.string(), Parsed, Err));
    CHECK(Parsed.size() == 3 && Parsed[0] == 0x1000 && Parsed[1] == 0x1010 && Parsed[2] == 0x1020);

    const auto BadNodes = TmpDir / "nodes_bad.txt";
    {
        std::ofstream Out(BadNodes);
        Out << "0x1000\n0x10ZZ\n";
    }
    CHECK(!WhpNodeCoverage::ParseNodeFile(BadNodes.string(), Parsed, Err));
    CHECK(!Err.empty());

    // ParseRangeSpec
    uint64_t Lo = 0, Hi = 0;
    CHECK(WhpNodeCoverage::ParseRangeSpec("0x1000:0x1080", Lo, Hi) && Lo == 0x1000 && Hi == 0x1080);
    CHECK(!WhpNodeCoverage::ParseRangeSpec("0x2000:0x1000", Lo, Hi));
    CHECK(!WhpNodeCoverage::ParseRangeSpec("bad", Lo, Hi));

    // DiscoverBasicBlockHeads: jnz +2, int3 (must skip), nop, call +0, ret.
    std::vector<uint8_t> Img(0x2000, 0x90);
    const size_t BaseOff = 0x1000;
    const uint8_t CodeBytes[] = {
        0x48, 0x85, 0xC0, // 0x1000: test rax, rax
        0x75, 0x02,       // 0x1003: jnz 0x1007
        0xCC,             // 0x1005: int3 (fall-through skipped because 0xCC)
        0x90,             // 0x1006: nop
        0xE8, 0x01, 0x00, 0x00, 0x00, // 0x1007: call 0x100D
        0xC3,             // 0x100C: ret
        0xC3,             // 0x100D: ret
    };
    std::memcpy(Img.data() + BaseOff, CodeBytes, sizeof(CodeBytes));
    std::vector<uint64_t> Heads;
    CHECK(WhpNodeCoverage::DiscoverBasicBlockHeads(Img.data(), Img.size(), 0x1000, 0x100E, Heads));
    CHECK(std::find(Heads.begin(), Heads.end(), 0x1000ULL) != Heads.end());
    CHECK(std::find(Heads.begin(), Heads.end(), 0x1007ULL) != Heads.end());
    CHECK(std::find(Heads.begin(), Heads.end(), 0x100CULL) != Heads.end());
    CHECK(std::find(Heads.begin(), Heads.end(), 0x100DULL) != Heads.end());
    CHECK(std::find(Heads.begin(), Heads.end(), 0x1005ULL) == Heads.end());

    // ArmNodes + ForkCleanPage + one-shot TryHandleBreakpoint + RestoreAllUnpatched + WriteReportJson.
    DirtyPageTracker Tracker;
    const uint64_t DrvBase = 0xFFFFF80100000000ULL;
    CHECK(Tracker.AddSpan(DrvBase + 0x1000, 0x1000, Img.data() + 0x1000, true));

    WhpNodeCoverage Cov;
    CHECK(Cov.ArmNodes(DrvBase, Img.data(), Img.size(), { 0x1000, 0x1005, 0x1007, 0x100D }, &Tracker));
    CHECK(Cov.IsArmed());
    CHECK(Img[0x1000] == 0xCC && Img[0x1007] == 0xCC && Img[0x100D] == 0xCC);
    const auto St0 = Cov.GetStats();
    CHECK(St0.ArmedNodes == 3 && St0.HitNodes == 0 && St0.PristineForkedPages == 1);

    // Dirty restore brings back pristine 0x48 byte (not 0xCC).
    Tracker.OnPreWrite(DrvBase + 0x1000, 1);
    Img[0x1000] = 0xAA;
    CHECK(Tracker.RestoreDirtyPages() == 1);
    CHECK(Img[0x1000] == 0x48);
    Img[0x1000] = 0xCC;

    uint8_t Orig = 0;
    CHECK(Cov.TryHandleBreakpoint(DrvBase + 0x1000, &Orig) && Orig == 0x48 && Img[0x1000] == 0x48);
    CHECK(!Cov.TryHandleBreakpoint(DrvBase + 0x1000, &Orig)); // one-shot
    CHECK(!Cov.TryHandleBreakpoint(DrvBase + 0x1005, &Orig)); // genuine INT3 ignored

    Cov.RestoreAllUnpatched();
    CHECK(!Cov.IsArmed());
    CHECK(Img[0x1007] == 0xE8 && Img[0x100D] == 0xC3);

    const auto ReportPath = TmpDir / "cov.json";
    CHECK(Cov.WriteReportJson(ReportPath.string()));
    std::ifstream In(ReportPath);
    const std::string JsonText((std::istreambuf_iterator<char>(In)), std::istreambuf_iterator<char>());
    CHECK(JsonText.find("\"armed_nodes\": 3") != std::string::npos);
    CHECK(JsonText.find("\"hit_nodes\": 1") != std::string::npos);
    CHECK(JsonText.find("\"0x1000\"") != std::string::npos);
    CHECK(JsonText.find("\"0x1007\"") != std::string::npos);
    CHECK(JsonText.find("\"0x100d\"") != std::string::npos);

    Cov.Reset();
    std::filesystem::remove_all(TmpDir, Ec);
}

void TestWhpInsnTraps() {
    using namespace KevlarBackend;
    using namespace KevlarMem;

    std::vector<uint8_t> Img(0x2000, 0x90);
    // 0x1000: mov rax, cr3 (0F 20 D8)
    // 0x1003: mov cr3, rcx (0F 22 D9)
    // 0x1006: rdmsr (0F 32)
    // 0x1008: wrmsr (0F 30)
    // 0x100A: movabs rax, 0x0000300F320F20D8 (contains fake 0F 32 / 0F 30 / 0F 20 bytes inside immediate!)
    // 0x1014: ret (C3)
    const uint8_t Code[] = {
        0x0F, 0x20, 0xD8,
        0x0F, 0x22, 0xD9,
        0x0F, 0x32,
        0x0F, 0x30,
        0x41, 0x0F, 0x01, 0x3C, 0x24,
        0x48, 0xB8, 0xD8, 0x20, 0x0F, 0x32, 0x0F, 0x30, 0x00, 0x00,
        0xC3,
    };
    std::memcpy(Img.data() + 0x1000, Code, sizeof(Code));

    const uint64_t DrvBase = 0xFFFFF80100000000ULL;
    DirtyPageTracker Tracker;
    CHECK(Tracker.AddSpan(DrvBase + 0x1000, 0x1000, Img.data() + 0x1000, true));

    WhpInsnTraps& Traps = WhpInsnTraps::Instance();
    CHECK(Traps.ArmDriverImage(DrvBase, Img.data(), Img.size(), &Tracker));
    CHECK(Traps.IsArmed());
    CHECK(Traps.ArmedCount() == 5);
    CHECK(Img[0x1000] == 0xCC && Img[0x1003] == 0xCC && Img[0x1006] == 0xCC &&
          Img[0x1008] == 0xCC && Img[0x100A] == 0xCC);
    CHECK(Img[0x100F] == 0x48 && Img[0x1013] == 0x0F && Img[0x1014] == 0x32);

    InsnTrapSite Site{};
    CHECK(Traps.Lookup(DrvBase + 0x1000, Site) && Site.Kind == InsnTrapKind::MovFromCr3 && Site.GprIdx == 0 && Site.InsLen == 3);
    CHECK(Traps.Lookup(DrvBase + 0x1003, Site) && Site.Kind == InsnTrapKind::MovToCr3 && Site.GprIdx == 2 && Site.InsLen == 3);
    CHECK(Traps.Lookup(DrvBase + 0x1006, Site) && Site.Kind == InsnTrapKind::Rdmsr && Site.InsLen == 2);
    CHECK(Traps.Lookup(DrvBase + 0x1008, Site) && Site.Kind == InsnTrapKind::Wrmsr && Site.InsLen == 2);
    CHECK(Traps.Lookup(DrvBase + 0x100A, Site) && Site.Kind == InsnTrapKind::Invlpg &&
          Site.InsLen == 5 && Site.BaseGpr == 12 && Site.IndexGpr == 0xFF && Site.Scale == 0 && Site.Disp == 0);
    CHECK(!Traps.Lookup(DrvBase + 0x1013, Site));

    // Pristine page in DirtyPageTracker restores unpatched 0x0F / 0x41 bytes, not 0xCC.
    Tracker.OnPreWrite(DrvBase + 0x1000, 1);
    Img[0x1000] = 0xAA;
    CHECK(Tracker.RestoreDirtyPages() == 1);
    CHECK(Img[0x1000] == 0x0F);

    Img[0x1000] = 0xCC;
    Traps.RestoreAll();
    CHECK(!Traps.IsArmed());
    CHECK(Img[0x1000] == 0x0F && Img[0x1003] == 0x0F && Img[0x1006] == 0x0F &&
          Img[0x1008] == 0x0F && Img[0x100A] == 0x41);
    Traps.Reset();
}

void BuildSyntheticPe64(std::vector<uint8_t>& Img, uint32_t TextSize, uint32_t TextChars, uint8_t FillByte, bool HighEntropy) {
    const uint32_t ImageSize = 0x1000u + TextSize;
    Img.assign(ImageSize, 0);
    WriteLeAt<uint16_t>(Img.data(), 0x00, IMAGE_DOS_SIGNATURE);
    WriteLeAt<int32_t>(Img.data(), 0x3C, 0x40);
    WriteLeAt<uint32_t>(Img.data(), 0x40, IMAGE_NT_SIGNATURE);
    WriteLeAt<uint16_t>(Img.data(), 0x44, IMAGE_FILE_MACHINE_AMD64);
    WriteLeAt<uint16_t>(Img.data(), 0x46, 1); // NumberOfSections
    WriteLeAt<uint16_t>(Img.data(), 0x54, sizeof(IMAGE_OPTIONAL_HEADER64));
    WriteLeAt<uint16_t>(Img.data(), 0x58, IMAGE_NT_OPTIONAL_HDR64_MAGIC);
    WriteLeAt<uint32_t>(Img.data(), 0x58 + 0x10, 0x1000u); // EP
    WriteLeAt<uint64_t>(Img.data(), 0x58 + 0x18, 0xFFFFF80100000000ULL); // ImageBase
    WriteLeAt<uint32_t>(Img.data(), 0x58 + 0x38, ImageSize); // SizeOfImage
    WriteLeAt<uint32_t>(Img.data(), 0x58 + 0x6C, IMAGE_NUMBEROF_DIRECTORY_ENTRIES);
    const size_t SecOff = 0x58 + sizeof(IMAGE_OPTIONAL_HEADER64);
    std::memcpy(Img.data() + SecOff, ".text", 5);
    WriteLeAt<uint32_t>(Img.data(), SecOff + 8, TextSize);
    WriteLeAt<uint32_t>(Img.data(), SecOff + 12, 0x1000u);
    WriteLeAt<uint32_t>(Img.data(), SecOff + 16, TextSize);
    WriteLeAt<uint32_t>(Img.data(), SecOff + 20, 0x1000u);
    WriteLeAt<uint32_t>(Img.data(), SecOff + 36, TextChars);
    if (HighEntropy) {
        uint32_t State = 0x9E3779B9u;
        for (uint32_t I = 0; I < TextSize; ++I) {
            State ^= State << 13;
            State ^= State >> 17;
            State ^= State << 5;
            Img[0x1000u + I] = static_cast<uint8_t>(State & 0xFFu);
        }
    } else {
        std::memset(Img.data() + 0x1000u, FillByte, TextSize);
    }
    // 0x1000: rdmsr; mov rax, cr3; ret
    Img[0x1000] = 0x0F; Img[0x1001] = 0x32;
    Img[0x1002] = 0x0F; Img[0x1003] = 0x20; Img[0x1004] = 0xD8;
    Img[0x1005] = 0xC3;
}

void TestWhpTrapPolicyAndIntegrityGuard() {
    using namespace KevlarBackend;
    const uint64_t DrvBase = 0xFFFFF80100000000ULL;
    WhpInsnTraps& Traps = WhpInsnTraps::Instance();

    // Policy parser checks
    InsnTrapPolicy P = InsnTrapPolicy::Off;
    CHECK(ParseInsnTrapPolicy("auto", P) && P == InsnTrapPolicy::Auto);
    CHECK(ParseInsnTrapPolicy("AUTO", P) && P == InsnTrapPolicy::Auto);
    CHECK(ParseInsnTrapPolicy("On", P) && P == InsnTrapPolicy::On);
    CHECK(ParseInsnTrapPolicy("oFf", P) && P == InsnTrapPolicy::Off);
    CHECK(!ParseInsnTrapPolicy("", P));
    CHECK(!ParseInsnTrapPolicy(nullptr, P));
    CHECK(!ParseInsnTrapPolicy("invalid", P));
    CHECK(std::strcmp(InsnTrapPolicyName(InsnTrapPolicy::Auto), "auto") == 0);
    CHECK(std::strcmp(InsnTrapPolicyName(InsnTrapPolicy::On), "on") == 0);
    CHECK(std::strcmp(InsnTrapPolicyName(InsnTrapPolicy::Off), "off") == 0);

    // 1. Clean low-entropy RX PE64 -> IntegritySensitive == false, Auto arms 2 traps
    std::vector<uint8_t> CleanPe;
    BuildSyntheticPe64(CleanPe, 0x2000u, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, 0x90, false);
    ImageIntegrityReport Rpt = AssessImageIntegrityRisk(CleanPe.data(), CleanPe.size());
    CHECK(!Rpt.IntegritySensitive && !Rpt.HasWritableExec && Rpt.MaxExecEntropy < 1.0);
    CHECK(Traps.ArmDriverImage(DrvBase, CleanPe.data(), CleanPe.size(), nullptr, InsnTrapPolicy::Auto, &Rpt));
    CHECK(Traps.ArmedCount() == 2);
    CHECK(CleanPe[0x1000] == 0xCC && CleanPe[0x1002] == 0xCC);
    Traps.Reset();
    CHECK(CleanPe[0x1000] == 0x0F && CleanPe[0x1002] == 0x0F);

    // 2. High-entropy RX PE64 -> IntegritySensitive == true, Auto skips patching, On patches, Off skips
    std::vector<uint8_t> PackedPe;
    BuildSyntheticPe64(PackedPe, 0x2000u, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ, 0x90, true);
    Rpt = AssessImageIntegrityRisk(PackedPe.data(), PackedPe.size());
    CHECK(Rpt.IntegritySensitive && Rpt.Reason == "high_entropy_exec_section" && Rpt.MaxExecEntropy > 7.5);
    CHECK(Traps.ArmDriverImage(DrvBase, PackedPe.data(), PackedPe.size(), nullptr, InsnTrapPolicy::Auto, &Rpt));
    CHECK(Traps.ArmedCount() == 0 && !Traps.IsArmed());
    CHECK(PackedPe[0x1000] == 0x0F && PackedPe[0x1002] == 0x0F);

    CHECK(Traps.ArmDriverImage(DrvBase, PackedPe.data(), PackedPe.size(), nullptr, InsnTrapPolicy::On, &Rpt));
    CHECK(Traps.ArmedCount() == 2 && PackedPe[0x1000] == 0xCC && PackedPe[0x1002] == 0xCC);
    Traps.Reset();
    CHECK(PackedPe[0x1000] == 0x0F && PackedPe[0x1002] == 0x0F);

    CHECK(Traps.ArmDriverImage(DrvBase, PackedPe.data(), PackedPe.size(), nullptr, InsnTrapPolicy::Off, &Rpt));
    CHECK(Traps.ArmedCount() == 0 && Rpt.Reason == "disabled_by_policy");
    CHECK(PackedPe[0x1000] == 0x0F && PackedPe[0x1002] == 0x0F);
    Traps.Reset();

    // 3. Low-entropy RWX PE64 -> IntegritySensitive == true, HasWritableExec == true, Auto skips patching
    std::vector<uint8_t> RwxPe;
    BuildSyntheticPe64(RwxPe, 0x2000u, IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_MEM_WRITE, 0x90, false);
    Rpt = AssessImageIntegrityRisk(RwxPe.data(), RwxPe.size());
    CHECK(Rpt.IntegritySensitive && Rpt.HasWritableExec && Rpt.Reason == "rwx_exec_section");
    CHECK(Traps.ArmDriverImage(DrvBase, RwxPe.data(), RwxPe.size(), nullptr, InsnTrapPolicy::Auto, &Rpt));
    CHECK(Traps.ArmedCount() == 0 && !Traps.IsArmed());
    CHECK(RwxPe[0x1000] == 0x0F && RwxPe[0x1002] == 0x0F);
    Traps.Reset();
}

void TestWhpNestedSvmHelpers() {
    using namespace KevlarBackend;
    using namespace WhpDynLoad;

    // 1. VMCB layout & size invariants (AMD APM Vol 2 Appendix B).
    CHECK(sizeof(SvmVmcb) == 0x1000u);
    CHECK(offsetof(SvmVmcb, InterceptCr) == 0x000u);
    CHECK(offsetof(SvmVmcb, MsrpmBasePa) == 0x048u);
    CHECK(offsetof(SvmVmcb, VTpr) == 0x060u);
    CHECK(offsetof(SvmVmcb, ExitCode) == 0x070u);
    CHECK(kSvmExitInvlpga == 0x7AULL);
    CHECK((kSvmDefaultInterceptMisc1 & kSvmInterceptMisc1Invlpga) != 0u);
    CHECK((kSvmDefaultInterceptMisc2 & (1u << 7)) == 0u); // Bit 7 is RDTSCP, must stay 0 for L0 X64RdtscExit
    CHECK(offsetof(SvmVmcb, NRip) == 0x0C8u);
    CHECK(offsetof(SvmVmcb, Cs) == 0x410u);
    CHECK(offsetof(SvmVmcb, Efer) == 0x4D0u);
    CHECK(offsetof(SvmVmcb, Cr3) == 0x550u);
    CHECK(offsetof(SvmVmcb, Rip) == 0x578u);
    CHECK(offsetof(SvmVmcb, Rsp) == 0x5D8u);
    CHECK(offsetof(SvmVmcb, Rax) == 0x5F8u);
    CHECK(offsetof(SvmVmcb, Cr2) == 0x640u);
    CHECK(offsetof(SvmVmcb, GPat) == 0x668u);

    // 2. WHP <-> SVM 12-bit segment attribute conversion round-trip.
    CHECK(WhpSegAttrToSvm(0x209Bu) == 0x029Bu && SvmSegAttrToWhp(0x029Bu) == 0x209Bu);
    CHECK(WhpSegAttrToSvm(0xA09Bu) == 0x0A9Bu && SvmSegAttrToWhp(0x0A9Bu) == 0xA09Bu);
    CHECK(WhpSegAttrToSvm(0xC093u) == 0x0C93u && SvmSegAttrToWhp(0x0C93u) == 0xC093u);
    CHECK(WhpSegAttrToSvm(0x0093u) == 0x0093u && SvmSegAttrToWhp(0x0093u) == 0x0093u);
    CHECK(WhpSegAttrToSvm(0x008Bu) == 0x008Bu && SvmSegAttrToWhp(0x008Bu) == 0x008Bu);

    // 3. AMD DecodeAssists / ModRM GPR index ordering (differs from WhpBackend::GprRegName!).
    CHECK(SvmGprIndexToWhpReg(0) == WHvX64RegisterRax);
    CHECK(SvmGprIndexToWhpReg(1) == WHvX64RegisterRcx);
    CHECK(SvmGprIndexToWhpReg(2) == WHvX64RegisterRdx);
    CHECK(SvmGprIndexToWhpReg(3) == WHvX64RegisterRbx);
    CHECK(SvmGprIndexToWhpReg(4) == WHvX64RegisterRsp);
    CHECK(SvmGprIndexToWhpReg(5) == WHvX64RegisterRbp);
    CHECK(SvmGprIndexToWhpReg(6) == WHvX64RegisterRsi);
    CHECK(SvmGprIndexToWhpReg(7) == WHvX64RegisterRdi);
    CHECK(SvmGprIndexToWhpReg(9) == WHvX64RegisterR9);
    CHECK(SvmGprIndexToWhpReg(15) == WHvX64RegisterR15);
    CHECK(SvmGprIndexToUcReg(1) == 39 /*UC_X86_REG_RCX*/ || SvmGprIndexToUcReg(1) != SvmGprIndexToUcReg(3));
    CHECK(IsVmcbOwnedWhpReg(WHvX64RegisterRip) && IsVmcbOwnedWhpReg(WHvX64RegisterRax));
    CHECK(IsVmcbOwnedWhpReg(WHvX64RegisterRsp) && IsVmcbOwnedWhpReg(WHvX64RegisterCr3));
    CHECK(!IsVmcbOwnedWhpReg(WHvX64RegisterRcx) && !IsVmcbOwnedWhpReg(WHvX64RegisterCr8));

    // 4. Fallback MOV CRx decoder (when DecodeAssists bit 63 is clear).
    {
        const uint8_t MovR9Cr3[] = { 0x41, 0x0F, 0x20, 0xD9 }; // mov r9, cr3
        uint8_t Idx = 0; uint64_t Len = 0;
        CHECK(DecodeSvmMovCrGpr(MovR9Cr3, sizeof(MovR9Cr3), false, Idx, Len));
        CHECK(Idx == 9 && Len == 4);
        const uint8_t MovCr3R9[] = { 0x41, 0x0F, 0x22, 0xD9 }; // mov cr3, r9
        CHECK(DecodeSvmMovCrGpr(MovCr3R9, sizeof(MovCr3R9), true, Idx, Len));
        CHECK(Idx == 9 && Len == 4);
    }

    // 5. NestedVirtPolicy parser & backend policy fail-fast check.
    NestedVirtPolicy Pol = NestedVirtPolicy::Auto;
    CHECK(ParseNestedVirtPolicy("auto", Pol) && Pol == NestedVirtPolicy::Auto);
    CHECK(ParseNestedVirtPolicy("on", Pol) && Pol == NestedVirtPolicy::On);
    CHECK(ParseNestedVirtPolicy("off", Pol) && Pol == NestedVirtPolicy::Off);
    CHECK(!ParseNestedVirtPolicy("bogus", Pol));

    WhpProbeResult FakeProbe{};
    FakeProbe.Available = true;
    FakeProbe.Reason = "ok";
    FakeProbe.SupportsNestedSvm = false;
    BackendFlagRequirements Flags{};
    Flags.RequestedNested = NestedVirtPolicy::On;
    const BackendSelection SelFail = ResolveBackendSelection(BackendMode::Whp, Flags, FakeProbe, true);
    CHECK(!SelFail.Ok);
    FakeProbe.SupportsNestedSvm = true;
    const BackendSelection SelOk = ResolveBackendSelection(BackendMode::Whp, Flags, FakeProbe, true);
    CHECK(SelOk.Ok && SelOk.Active == BackendMode::Whp);

    // 6. Options 2/3/4: NCr3 layout, CR0/CR4/DR intercepts, MOV DR fallback decoder, and WHP flag gating.
    CHECK(offsetof(SvmVmcb, NCr3) == 0x0B0u);
    CHECK((kSvmDefaultInterceptCr & (kSvmInterceptCr0Read | kSvmInterceptCr0Write | kSvmInterceptCr4Read | kSvmInterceptCr4Write)) ==
          (kSvmInterceptCr0Read | kSvmInterceptCr0Write | kSvmInterceptCr4Read | kSvmInterceptCr4Write));
    CHECK(kSvmDefaultInterceptDr == 0x00FF00FFu);
    {
        const uint8_t MovRaxDr7[] = { 0x0F, 0x21, 0xF8 };       // mov rax, dr7
        const uint8_t MovDr0R9[]  = { 0x41, 0x0F, 0x23, 0xC1 }; // mov dr0, r9
        uint8_t Idx = 0; uint64_t Len = 0;
        CHECK(DecodeSvmMovCrGpr(MovRaxDr7, sizeof(MovRaxDr7), false, Idx, Len) && Idx == 0 && Len == 3);
        CHECK(DecodeSvmMovCrGpr(MovDr0R9, sizeof(MovDr0R9), true, Idx, Len) && Idx == 9 && Len == 4);
    }
    {
        BackendFlagRequirements Gf{};
        Gf.WatchRvaCount = 3;
        Gf.HasStopRva = true;
        CHECK(ResolveBackendSelection(BackendMode::Whp, Gf, FakeProbe, true).Ok); // 4 HW DR slots
        Gf.WatchRvaCount = 4;
        CHECK(!ResolveBackendSelection(BackendMode::Whp, Gf, FakeProbe, true).Ok); // 5 > 4 slots
        Gf = {};
        Gf.WatchDrvWrites = true;
        FakeProbe.SupportsNpt1Gb = false;
        CHECK(!ResolveBackendSelection(BackendMode::Whp, Gf, FakeProbe, true).Ok);
        FakeProbe.SupportsNpt1Gb = true;
        CHECK(ResolveBackendSelection(BackendMode::Whp, Gf, FakeProbe, true).Ok);
    }
}

} // namespace

int main() {
    TestMiniJson();
    TestXxteaRoundTrip();
    TestPeMapperAndForwarder();
    TestSymParserMalformedMsf();
    TestUtilsHelpers();
    TestSubsystemRegistry();
    TestPeView();
    TestUnalignedIo();
    TestWhpDynLoadAndBackendPolicy();
    TestGuestCpuStateAndBackendContract();
    TestDirtyPageTrackerAndForkCache();
    TestWhpNodeCoverage();
    TestWhpInsnTraps();
    TestWhpTrapPolicyAndIntegrityGuard();
    TestWhpNestedSvmHelpers();
    if (gFailures == 0) {
        std::printf("kevlar_cpp_unit_tests: ALL 15 SUITES PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "kevlar_cpp_unit_tests: %d FAILURE(S)\n", gFailures);
    return 1;
}
