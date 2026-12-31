#include <windows.h>
#include <Zydis/Zydis.h>
#include <algorithm>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

struct SpecialSite {
    uint32_t Rva;
    std::string Mnemonic;
};

struct WindowCandidate {
    std::string Section;
    uint32_t Rva;
    uint32_t Size;
    uint64_t DecodedInsns;
    uint64_t DecodeErrors;
    uint64_t IndirectBranches;
    uint64_t StackOps;
    uint64_t FlagStackOps;
    uint64_t BitwiseOps;
    double Score;
    std::string Classification;
};

struct SectionReport {
    std::string Name;
    uint32_t VirtualAddress = 0;
    uint32_t VirtualSize = 0;
    uint32_t RawSize = 0;
    uint32_t Characteristics = 0;
    double Entropy = 0.0;
    bool Executable = false;
    bool ContainsEntryPoint = false;
    uint64_t DecodedInsns = 0;
    uint64_t DecodeErrors = 0;
    uint64_t IndirectJumpsCalls = 0;
    uint64_t StackOps = 0;
    uint64_t FlagStackOps = 0;
    uint64_t BitwiseOps = 0;
    std::string Classification;
    std::vector<SpecialSite> SpecialSites;
};

struct BinaryReport {
    std::string Path;
    bool Ok = false;
    std::string Error;
    uint64_t FileSize = 0;
    uint64_t ImageBase = 0;
    uint32_t EntryPointRva = 0;
    std::string EntrySection;
    std::vector<SectionReport> Sections;
    std::vector<WindowCandidate> TopCandidates;
};

static std::string JsonEscape(const std::string& S) {
    std::string Out;
    for (unsigned char C : S) {
        switch (C) {
        case '"': Out += "\\\""; break;
        case '\\': Out += "\\\\"; break;
        case '\n': Out += "\\n"; break;
        case '\r': Out += "\\r"; break;
        case '\t': Out += "\\t"; break;
        default:
            if (C < 0x20) {
                char Buf[8] = {};
                sprintf_s(Buf, "\\u%04x", (unsigned)C);
                Out += Buf;
            } else {
                Out.push_back((char)C);
            }
        }
    }
    return Out;
}

static double CalcEntropy(const uint8_t* Data, size_t Len) {
    if (!Data || Len == 0) return 0.0;
    uint64_t Freq0[256] = {};
    uint64_t Freq1[256] = {};
    uint64_t Freq2[256] = {};
    uint64_t Freq3[256] = {};
    size_t I = 0;
    for (; I + 4 <= Len; I += 4) {
        Freq0[Data[I]]++;
        Freq1[Data[I + 1]]++;
        Freq2[Data[I + 2]]++;
        Freq3[Data[I + 3]]++;
    }
    for (; I < Len; I++) Freq0[Data[I]]++;
    double Ent = 0.0;
    double InvN = 1.0 / (double)Len;
    for (int B = 0; B < 256; B++) {
        uint64_t C = Freq0[B] + Freq1[B] + Freq2[B] + Freq3[B];
        if (C == 0) continue;
        double P = (double)C * InvN;
        Ent -= P * std::log2(P);
    }
    return Ent;
}

static bool IsIndirectBranch(const ZydisDecoder* Decoder, const ZydisDecoderContext* Ctx,
                             const ZydisDecodedInstruction& Ins) {
    if (Ins.operand_count_visible < 1) return false;
    ZydisDecodedOperand Ops[ZYDIS_MAX_OPERAND_COUNT];
    if (!ZYAN_SUCCESS(ZydisDecoderDecodeOperands(Decoder, Ctx, &Ins, Ops, Ins.operand_count_visible)))
        return false;
    return Ops[0].type == ZYDIS_OPERAND_TYPE_REGISTER || Ops[0].type == ZYDIS_OPERAND_TYPE_MEMORY;
}

static const char* ClassifySlice(
    uint64_t RawSize,
    double Entropy,
    uint64_t Decoded,
    uint64_t Errors,
    uint64_t Indirect,
    uint64_t StackOps,
    uint64_t FlagOps,
    uint64_t BitwiseOps)
{
    if (RawSize == 0) return "UNBACKED_RAW_ZERO";
    if (Decoded + Errors == 0) return "NO_DECODE_DATA";
    double ErrRate = (double)Errors / (double)(Decoded + Errors);
    if (Entropy > 7.45 && ErrRate > 0.08) return "PACKED_OR_ENCRYPTED_STUB";
    double BitRatio = Decoded ? (double)BitwiseOps / (double)Decoded : 0.0;
    double StackRatio = Decoded ? (double)(StackOps + FlagOps * 3) / (double)Decoded : 0.0;
    if (Indirect >= 8 && (FlagOps >= 2 || StackRatio > 0.25)) return "VM_DISPATCH_SUSPECT";
    if (BitRatio > 0.30 || FlagOps >= 4) return "OBFUSCATED_HANDLER";
    return "NATIVE_CODE";
}

static BinaryReport AnalyzeBinary(const std::string& Path) {
    BinaryReport Rep;
    Rep.Path = Path;

    std::ifstream F(Path, std::ios::binary | std::ios::ate);
    if (!F.is_open()) {
        Rep.Error = "open_failed";
        return Rep;
    }
    std::streamsize Sz = F.tellg();
    F.seekg(0, std::ios::beg);
    std::vector<uint8_t> Buf((size_t)Sz);
    if (Sz > 0 && !F.read((char*)Buf.data(), Sz)) {
        Rep.Error = "read_failed";
        return Rep;
    }
    Rep.FileSize = (uint64_t)Sz;

    if (Buf.size() < sizeof(IMAGE_DOS_HEADER)) {
        Rep.Error = "too_small";
        return Rep;
    }
    auto Dos = (const IMAGE_DOS_HEADER*)Buf.data();
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew < 0) {
        Rep.Error = "invalid_pe";
        return Rep;
    }
    const size_t NtOff = (size_t)Dos->e_lfanew;
    if (NtOff > Buf.size() || sizeof(IMAGE_NT_HEADERS64) > Buf.size() - NtOff) {
        Rep.Error = "invalid_pe";
        return Rep;
    }
    auto Nt = (const IMAGE_NT_HEADERS64*)(Buf.data() + NtOff);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        Rep.Error = "not_pe64";
        return Rep;
    }

    const size_t OptHdrSize = Nt->FileHeader.SizeOfOptionalHeader;
    const size_t OptOff = NtOff + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);
    if (OptOff > Buf.size() || OptHdrSize > Buf.size() - OptOff) {
        Rep.Error = "invalid_section_table";
        return Rep;
    }
    const size_t SecOff = OptOff + OptHdrSize;
    const size_t NumSections = Nt->FileHeader.NumberOfSections;
    if (SecOff > Buf.size() || NumSections > (Buf.size() - SecOff) / sizeof(IMAGE_SECTION_HEADER)) {
        Rep.Error = "invalid_section_table";
        return Rep;
    }

    Rep.Ok = true;
    Rep.ImageBase = Nt->OptionalHeader.ImageBase;
    Rep.EntryPointRva = Nt->OptionalHeader.AddressOfEntryPoint;

    ZydisDecoder Decoder;
    ZydisDecoderInit(&Decoder, ZYDIS_MACHINE_MODE_LONG_64, ZYDIS_STACK_WIDTH_64);

    auto SecHdr = IMAGE_FIRST_SECTION(Nt);
    for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; S++) {
        const auto& H = SecHdr[S];
        SectionReport Sr;
        char NameBuf[9] = {};
        memcpy(NameBuf, H.Name, 8);
        Sr.Name = NameBuf;
        Sr.VirtualAddress = H.VirtualAddress;
        Sr.VirtualSize = H.Misc.VirtualSize;
        Sr.RawSize = H.SizeOfRawData;
        Sr.Characteristics = H.Characteristics;
        Sr.Executable = (H.Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0;

        uint32_t SecEndRva = H.VirtualAddress + (std::max)(H.Misc.VirtualSize, H.SizeOfRawData);
        if (Rep.EntryPointRva >= H.VirtualAddress && Rep.EntryPointRva < SecEndRva) {
            Sr.ContainsEntryPoint = true;
            Rep.EntrySection = Sr.Name;
        }

        size_t Off = H.PointerToRawData;
        size_t Len = H.SizeOfRawData;
        if (Off < Buf.size() && Len > 0) {
            if (Off + Len > Buf.size()) Len = Buf.size() - Off;
            const uint8_t* SecBytes = Buf.data() + Off;
            Sr.Entropy = CalcEntropy(SecBytes, Len);

            bool ShouldScan = Sr.Executable || Sr.ContainsEntryPoint || Sr.Name == ".vmp0" || Sr.Name == ".vmp1";
            if (ShouldScan) {
                const size_t ScanLimit = (std::min)(Len, (size_t)(4 * 1024 * 1024));
                const size_t WinSize = 4096;

                size_t Pos = 0;
                WindowCandidate CurWin = {};
                auto FlushWindow = [&](size_t WinStart, size_t BytesInWin) {
                    if (CurWin.DecodedInsns < 20) return;
                    double Score = (double)CurWin.IndirectBranches * 5.0
                                 + (double)CurWin.FlagStackOps * 10.0
                                 + (double)CurWin.StackOps * 0.5
                                 + (double)CurWin.BitwiseOps * 0.4;
                    CurWin.Section = Sr.Name;
                    CurWin.Rva = H.VirtualAddress + (uint32_t)WinStart;
                    CurWin.Size = (uint32_t)BytesInWin;
                    CurWin.Score = Score;
                    CurWin.Classification = ClassifySlice(
                        BytesInWin, Sr.Entropy,
                        CurWin.DecodedInsns, CurWin.DecodeErrors,
                        CurWin.IndirectBranches, CurWin.StackOps,
                        CurWin.FlagStackOps, CurWin.BitwiseOps);
                    Rep.TopCandidates.push_back(CurWin);
                    CurWin = {};
                };

                size_t WinStart = 0;
                while (Pos < ScanLimit) {
                    if (Pos - WinStart >= WinSize) {
                        FlushWindow(WinStart, Pos - WinStart);
                        WinStart = Pos;
                    }
                    ZydisDecodedInstruction Ins;
                    ZydisDecoderContext Ctx;
                    ZyanStatus St = ZydisDecoderDecodeInstruction(&Decoder, &Ctx, SecBytes + Pos, ScanLimit - Pos, &Ins);
                    if (ZYAN_SUCCESS(St)) {
                        Sr.DecodedInsns++;
                        CurWin.DecodedInsns++;
                        uint32_t Rva = H.VirtualAddress + (uint32_t)Pos;

                        switch (Ins.mnemonic) {
                        case ZYDIS_MNEMONIC_JMP:
                        case ZYDIS_MNEMONIC_CALL:
                            if (IsIndirectBranch(&Decoder, &Ctx, Ins)) {
                                Sr.IndirectJumpsCalls++;
                                CurWin.IndirectBranches++;
                            }
                            break;
                        case ZYDIS_MNEMONIC_PUSH:
                        case ZYDIS_MNEMONIC_POP:
                            Sr.StackOps++;
                            CurWin.StackOps++;
                            break;
                        case ZYDIS_MNEMONIC_PUSHFQ:
                        case ZYDIS_MNEMONIC_POPFQ:
                            Sr.FlagStackOps++;
                            CurWin.FlagStackOps++;
                            break;
                        case ZYDIS_MNEMONIC_XOR:
                        case ZYDIS_MNEMONIC_NOT:
                        case ZYDIS_MNEMONIC_NEG:
                        case ZYDIS_MNEMONIC_AND:
                        case ZYDIS_MNEMONIC_OR:
                        case ZYDIS_MNEMONIC_ROL:
                        case ZYDIS_MNEMONIC_ROR:
                            Sr.BitwiseOps++;
                            CurWin.BitwiseOps++;
                            break;
                        case ZYDIS_MNEMONIC_CPUID:
                        case ZYDIS_MNEMONIC_RDTSC:
                        case ZYDIS_MNEMONIC_RDTSCP:
                        case ZYDIS_MNEMONIC_RDMSR:
                        case ZYDIS_MNEMONIC_VMCALL:
                            if (Sr.SpecialSites.size() < 128) {
                                const char* MnStr = ZydisMnemonicGetString(Ins.mnemonic);
                                Sr.SpecialSites.push_back({ Rva, MnStr ? MnStr : "unknown" });
                            }
                            break;
                        default:
                            break;
                        }
                        Pos += Ins.length ? Ins.length : 1;
                    } else {
                        Sr.DecodeErrors++;
                        CurWin.DecodeErrors++;
                        Pos++;
                    }
                }
                FlushWindow(WinStart, Pos - WinStart);
            }
        }
        Sr.Classification = ClassifySlice(
            Sr.RawSize, Sr.Entropy,
            Sr.DecodedInsns, Sr.DecodeErrors,
            Sr.IndirectJumpsCalls, Sr.StackOps,
            Sr.FlagStackOps, Sr.BitwiseOps);
        Rep.Sections.push_back(std::move(Sr));
    }

    std::sort(Rep.TopCandidates.begin(), Rep.TopCandidates.end(),
        [](const WindowCandidate& A, const WindowCandidate& B) { return A.Score > B.Score; });
    if (Rep.TopCandidates.size() > 15) Rep.TopCandidates.resize(15);
    return Rep;
}

static std::string HexU64(uint64_t V) {
    char Buf[32] = {};
    sprintf_s(Buf, "0x%llx", (unsigned long long)V);
    return Buf;
}

int main(int argc, char** argv) {
    std::string OutJson;
    std::vector<std::string> Targets;
    for (int I = 1; I < argc; I++) {
        std::string Arg = argv[I];
        if (Arg == "--json-out" && I + 1 < argc) {
            OutJson = argv[++I];
        } else {
            Targets.push_back(Arg);
        }
    }
    if (Targets.empty()) {
        std::cerr << "Usage: zydis_vm_classifier.exe [--json-out path.json] <pe1.sys> [pe2.dll ...]\n";
        return 1;
    }

    std::ostringstream Os;
    Os << "{\n  \"tool\": \"zydis_vm_classifier\",\n  \"targets\": [\n";
    for (size_t T = 0; T < Targets.size(); T++) {
        BinaryReport R = AnalyzeBinary(Targets[T]);
        Os << "    {\n";
        Os << "      \"path\": \"" << JsonEscape(R.Path) << "\",\n";
        Os << "      \"ok\": " << (R.Ok ? "true" : "false") << ",\n";
        Os << "      \"error\": \"" << JsonEscape(R.Error) << "\",\n";
        Os << "      \"file_size\": " << R.FileSize << ",\n";
        Os << "      \"image_base\": \"" << HexU64(R.ImageBase) << "\",\n";
        Os << "      \"entry_point_rva\": \"" << HexU64(R.EntryPointRva) << "\",\n";
        Os << "      \"entry_section\": \"" << JsonEscape(R.EntrySection) << "\",\n";
        Os << "      \"sections\": [\n";
        for (size_t S = 0; S < R.Sections.size(); S++) {
            const auto& Sec = R.Sections[S];
            Os << "        {\n";
            Os << "          \"name\": \"" << JsonEscape(Sec.Name) << "\",\n";
            Os << "          \"virtual_address\": \"" << HexU64(Sec.VirtualAddress) << "\",\n";
            Os << "          \"virtual_size\": " << Sec.VirtualSize << ",\n";
            Os << "          \"raw_size\": " << Sec.RawSize << ",\n";
            Os << "          \"executable\": " << (Sec.Executable ? "true" : "false") << ",\n";
            Os << "          \"contains_entry\": " << (Sec.ContainsEntryPoint ? "true" : "false") << ",\n";
            Os << "          \"entropy\": " << std::fixed << std::setprecision(4) << Sec.Entropy << ",\n";
            Os << "          \"decoded_insns\": " << Sec.DecodedInsns << ",\n";
            Os << "          \"decode_errors\": " << Sec.DecodeErrors << ",\n";
            Os << "          \"indirect_branches\": " << Sec.IndirectJumpsCalls << ",\n";
            Os << "          \"stack_ops\": " << Sec.StackOps << ",\n";
            Os << "          \"flag_stack_ops\": " << Sec.FlagStackOps << ",\n";
            Os << "          \"bitwise_ops\": " << Sec.BitwiseOps << ",\n";
            Os << "          \"classification\": \"" << Sec.Classification << "\",\n";
            Os << "          \"special_sites\": [";
            for (size_t K = 0; K < Sec.SpecialSites.size(); K++) {
                Os << "{\"rva\": \"" << HexU64(Sec.SpecialSites[K].Rva)
                   << "\", \"mnemonic\": \"" << Sec.SpecialSites[K].Mnemonic << "\"}";
                if (K + 1 < Sec.SpecialSites.size()) Os << ", ";
            }
            Os << "]\n        }";
            if (S + 1 < R.Sections.size()) Os << ",";
            Os << "\n";
        }
        Os << "      ],\n      \"top_candidates\": [\n";
        for (size_t C = 0; C < R.TopCandidates.size(); C++) {
            const auto& W = R.TopCandidates[C];
            Os << "        {\"section\": \"" << JsonEscape(W.Section)
               << "\", \"rva\": \"" << HexU64(W.Rva)
               << "\", \"size\": " << W.Size
               << ", \"decoded_insns\": " << W.DecodedInsns
               << ", \"decode_errors\": " << W.DecodeErrors
               << ", \"indirect_branches\": " << W.IndirectBranches
               << ", \"stack_ops\": " << W.StackOps
               << ", \"flag_stack_ops\": " << W.FlagStackOps
               << ", \"bitwise_ops\": " << W.BitwiseOps
               << ", \"score\": " << std::fixed << std::setprecision(2) << W.Score
               << ", \"classification\": \"" << W.Classification << "\"}";
            if (C + 1 < R.TopCandidates.size()) Os << ",";
            Os << "\n";
        }
        Os << "      ]\n    }";
        if (T + 1 < Targets.size()) Os << ",";
        Os << "\n";
    }
    Os << "  ]\n}\n";

    std::string Result = Os.str();
    if (!OutJson.empty()) {
        std::ofstream FOut(OutJson, std::ios::binary | std::ios::trunc);
        FOut << Result;
        std::cout << "[OK] Wrote Zydis classifier JSON to " << OutJson << "\n";
    } else {
        std::cout << Result;
    }
    return 0;
}
