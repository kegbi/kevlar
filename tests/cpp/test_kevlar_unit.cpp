#include "host/config/mini_json.h"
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
    if (gFailures == 0) {
        std::printf("kevlar_cpp_unit_tests: ALL 8 SUITES PASSED\n");
        return 0;
    }
    std::fprintf(stderr, "kevlar_cpp_unit_tests: %d FAILURE(S)\n", gFailures);
    return 1;
}
