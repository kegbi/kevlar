#define NOMINMAX
#include <windows.h>
#include <dia2.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <fstream>
#include <iostream>
#include <set>
#include <sstream>
#include <string>
#include <vector>

#pragma comment(lib, "diaguids.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")

namespace {

std::string WideToUtf8(const std::wstring& W) {
    if (W.empty()) return {};
    int Len = WideCharToMultiByte(CP_UTF8, 0, W.c_str(), (int)W.size(), nullptr, 0, nullptr, nullptr);
    if (Len <= 0) return {};
    std::string Out((size_t)Len, '\0');
    WideCharToMultiByte(CP_UTF8, 0, W.c_str(), (int)W.size(), &Out[0], Len, nullptr, nullptr);
    return Out;
}

std::wstring Utf8ToWide(const std::string& S) {
    if (S.empty()) return {};
    int Len = MultiByteToWideChar(CP_UTF8, 0, S.c_str(), (int)S.size(), nullptr, 0);
    if (Len <= 0) return {};
    std::wstring Out((size_t)Len, L'\0');
    MultiByteToWideChar(CP_UTF8, 0, S.c_str(), (int)S.size(), &Out[0], Len);
    return Out;
}

std::string SanitizeMacro(const std::string& In) {
    std::string Out;
    Out.reserve(In.size());
    for (char C : In) {
        if (std::isalnum((unsigned char)C)) {
            Out.push_back((char)std::toupper((unsigned char)C));
        } else {
            if (Out.empty() || Out.back() != '_') Out.push_back('_');
        }
    }
    while (!Out.empty() && Out.front() == '_') Out.erase(Out.begin());
    while (!Out.empty() && Out.back() == '_') Out.pop_back();
    return Out.empty() ? "UNKNOWN" : Out;
}

std::vector<std::string> SplitCsv(const std::string& Csv) {
    std::vector<std::string> Out;
    std::stringstream Ss(Csv);
    std::string Item;
    while (std::getline(Ss, Item, ',')) {
        while (!Item.empty() && std::isspace((unsigned char)Item.front())) Item.erase(Item.begin());
        while (!Item.empty() && std::isspace((unsigned char)Item.back())) Item.pop_back();
        if (!Item.empty()) Out.push_back(Item);
    }
    return Out;
}

HRESULT CreateDiaDataSource(IDiaDataSource** OutSource, HMODULE& OutDiaMod) {
    OutDiaMod = nullptr;
    HRESULT Hr = CoCreateInstance(CLSID_DiaSource, nullptr, CLSCTX_INPROC_SERVER,
                                  IID_IDiaDataSource, (void**)OutSource);
    if (SUCCEEDED(Hr)) return Hr;

    // Fallback without COM registration: load msdia140.dll directly.
    HMODULE Mod = LoadLibraryW(L"msdia140.dll");
    if (!Mod) return Hr;
    using DllGetClassObjectFn = HRESULT(WINAPI*)(REFCLSID, REFIID, LPVOID*);
    auto GetClassObj = (DllGetClassObjectFn)GetProcAddress(Mod, "DllGetClassObject");
    if (!GetClassObj) {
        FreeLibrary(Mod);
        return HRESULT_FROM_WIN32(ERROR_PROC_NOT_FOUND);
    }
    IClassFactory* Factory = nullptr;
    Hr = GetClassObj(CLSID_DiaSource, IID_IClassFactory, (void**)&Factory);
    if (FAILED(Hr) || !Factory) {
        FreeLibrary(Mod);
        return Hr;
    }
    Hr = Factory->CreateInstance(nullptr, IID_IDiaDataSource, (void**)OutSource);
    Factory->Release();
    if (FAILED(Hr)) {
        FreeLibrary(Mod);
        return Hr;
    }
    OutDiaMod = Mod;
    return S_OK;
}

void PrintHelp(const char* Exe) {
    fprintf(stdout,
        "Usage: %s <ntoskrnl.pdb> [--out <header.h>] [--structs <comma-list>]\n"
        "Options:\n"
        "  --help, -h         Show this help text and exit\n"
        "  --out <header.h>   Write generated C header macros to file (default: stdout)\n"
        "  --structs <list>   Comma-separated UDT names to dump\n",
        Exe ? Exe : "pdb_layout.exe");
}

void EmitStruct(IDiaSymbol* Global, const std::string& Name, std::ostream& Out) {
    std::wstring WName = Utf8ToWide(Name);
    IDiaEnumSymbols* EnumSyms = nullptr;
    if (FAILED(Global->findChildren(SymTagUDT, WName.c_str(), nsCaseSensitive, &EnumSyms)) || !EnumSyms) {
        Out << "// [MISSING] " << Name << "\n\n";
        return;
    }

    IDiaSymbol* Udt = nullptr;
    ULONG Fetched = 0;
    bool Found = false;
    while (SUCCEEDED(EnumSyms->Next(1, &Udt, &Fetched)) && Fetched == 1 && Udt) {
        ULONGLONG Len = 0;
        if (SUCCEEDED(Udt->get_length(&Len)) && Len > 0) {
            Found = true;
            break;
        }
        Udt->Release();
        Udt = nullptr;
    }
    EnumSyms->Release();

    if (!Found || !Udt) {
        Out << "// [MISSING] " << Name << "\n\n";
        return;
    }

    ULONGLONG StructSize = 0;
    Udt->get_length(&StructSize);
    const std::string Prefix = "GEN_" + SanitizeMacro(Name);
    Out << "// " << Name << " (size=0x" << std::hex << StructSize << std::dec << ")\n";
    Out << "#define " << Prefix << "_SIZE 0x" << std::hex << StructSize << "u\n";

    IDiaEnumSymbols* Fields = nullptr;
    if (SUCCEEDED(Udt->findChildren(SymTagData, nullptr, nsNone, &Fields)) && Fields) {
        struct FieldEntry {
            LONG Offset = 0;
            std::string Name;
        };
        std::vector<FieldEntry> List;
        IDiaSymbol* Field = nullptr;
        ULONG Got = 0;
        while (SUCCEEDED(Fields->Next(1, &Field, &Got)) && Got == 1 && Field) {
            DWORD LocType = 0;
            Field->get_locationType(&LocType);
            if (LocType == LocIsThisRel) {
                LONG Off = 0;
                BSTR BName = nullptr;
                if (SUCCEEDED(Field->get_offset(&Off)) && SUCCEEDED(Field->get_name(&BName)) && BName) {
                    List.push_back({ Off, WideToUtf8(std::wstring(BName)) });
                    SysFreeString(BName);
                }
            }
            Field->Release();
        }
        Fields->Release();

        std::sort(List.begin(), List.end(), [](const FieldEntry& A, const FieldEntry& B) {
            if (A.Offset != B.Offset) return A.Offset < B.Offset;
            return A.Name < B.Name;
        });
        std::set<std::string> SeenMacros;
        for (const auto& F : List) {
            std::string Macro = Prefix + "_" + SanitizeMacro(F.Name) + "_OFFSET";
            if (!SeenMacros.insert(Macro).second) continue;
            Out << "#define " << Macro << " 0x" << std::hex << F.Offset << "u\n";
        }
    }
    Out << "\n";
    Udt->Release();
}

} // namespace

int main(int Argc, char* Argv[]) {
    if (Argc < 2) {
        PrintHelp(Argc > 0 ? Argv[0] : "pdb_layout.exe");
        return 1;
    }

    std::string PdbPath;
    std::string OutPath;
    std::vector<std::string> Structs = {
        "_KPCR", "_KPRCB", "_KSPIN_LOCK_QUEUE",
        "_KTHREAD", "_ETHREAD", "_KPROCESS", "_EPROCESS",
        "_DRIVER_OBJECT", "_DEVICE_OBJECT", "_IRP",
        "_IO_STACK_LOCATION", "_MDL", "_FILE_OBJECT",
        "_KLDR_DATA_TABLE_ENTRY", "_KUSER_SHARED_DATA"
    };

    for (int I = 1; I < Argc; ++I) {
        std::string Arg = Argv[I];
        if (Arg == "--help" || Arg == "-h") {
            PrintHelp(Argv[0]);
            return 0;
        }
        if (Arg == "--out") {
            if (I + 1 >= Argc) {
                fprintf(stderr, "Missing argument for --out\n");
                return 1;
            }
            OutPath = Argv[++I];
        } else if (Arg == "--structs") {
            if (I + 1 >= Argc) {
                fprintf(stderr, "Missing argument for --structs\n");
                return 1;
            }
            Structs = SplitCsv(Argv[++I]);
        } else if (PdbPath.empty()) {
            PdbPath = Arg;
        } else {
            fprintf(stderr, "Unexpected argument: %s\n", Arg.c_str());
            return 1;
        }
    }

    if (PdbPath.empty()) {
        fprintf(stderr, "Missing required PDB path.\n");
        return 1;
    }

    HRESULT Hr = CoInitializeEx(nullptr, COINIT_MULTITHREADED);
    const bool DidCoInit = SUCCEEDED(Hr);

    IDiaDataSource* Source = nullptr;
    HMODULE DiaMod = nullptr;
    Hr = CreateDiaDataSource(&Source, DiaMod);
    if (FAILED(Hr) || !Source) {
        fprintf(stderr, "Failed to instantiate DIA IDiaDataSource (HRESULT=0x%08lx). Ensure msdia140.dll is available.\n", (unsigned long)Hr);
        if (DidCoInit) CoUninitialize();
        return 1;
    }

    std::wstring WPdb = Utf8ToWide(PdbPath);
    Hr = Source->loadDataFromPdb(WPdb.c_str());
    if (FAILED(Hr)) {
        fprintf(stderr, "Failed to load PDB '%s' (HRESULT=0x%08lx)\n", PdbPath.c_str(), (unsigned long)Hr);
        Source->Release();
        if (DiaMod) FreeLibrary(DiaMod);
        if (DidCoInit) CoUninitialize();
        return 1;
    }

    IDiaSession* Session = nullptr;
    Hr = Source->openSession(&Session);
    if (FAILED(Hr) || !Session) {
        fprintf(stderr, "openSession failed (HRESULT=0x%08lx)\n", (unsigned long)Hr);
        Source->Release();
        if (DiaMod) FreeLibrary(DiaMod);
        if (DidCoInit) CoUninitialize();
        return 1;
    }

    IDiaSymbol* Global = nullptr;
    Hr = Session->get_globalScope(&Global);
    if (FAILED(Hr) || !Global) {
        fprintf(stderr, "get_globalScope failed (HRESULT=0x%08lx)\n", (unsigned long)Hr);
        Session->Release();
        Source->Release();
        if (DiaMod) FreeLibrary(DiaMod);
        if (DidCoInit) CoUninitialize();
        return 1;
    }

    std::ostringstream Buf;
    Buf << "#pragma once\n";
    Buf << "// Auto-generated by pdb_layout from " << PdbPath << "\n\n";
    for (const auto& S : Structs) {
        EmitStruct(Global, S, Buf);
    }

    bool Ok = true;
    if (!OutPath.empty()) {
        std::ofstream Out(OutPath, std::ios::binary | std::ios::trunc);
        if (!Out.is_open()) {
            fprintf(stderr, "Failed to write header: %s\n", OutPath.c_str());
            Ok = false;
        } else {
            Out << Buf.str();
            Ok = Out.good();
        }
    } else {
        std::cout << Buf.str();
    }

    Global->Release();
    Session->Release();
    Source->Release();
    if (DiaMod) FreeLibrary(DiaMod);
    if (DidCoInit) CoUninitialize();
    return Ok ? 0 : 1;
}
