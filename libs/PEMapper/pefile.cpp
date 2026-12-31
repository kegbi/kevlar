#include "pefile.h"
#include <Logger/Logger.h>
#include <SymParser/symparser.hpp>
#include <algorithm>
#include <cctype>
#include <shared_mutex>
#include <vector>

namespace {
std::string g_import_search_dir;
std::shared_mutex g_mod_list_mutex;

std::string GetSystem32FilePathLocal(const char* fileName) {
    char sysDir[MAX_PATH]{};
    const UINT len = GetSystemDirectoryA(sysDir, MAX_PATH);
    std::string base = (len > 0 && len < MAX_PATH) ? std::string(sysDir, len) : std::string("C:\\Windows\\System32");
    if (!base.empty() && base.back() != '\\') {
        base.push_back('\\');
    }
    return fileName ? (base + fileName) : base;
}
} // namespace

void PEFile::SetImportSearchDir(std::string dir) {
    if (!dir.empty() && dir.back() != '\\' && dir.back() != '/') {
        dir.push_back('\\');
    }
    g_import_search_dir = std::move(dir);
}

std::unordered_map<std::string, PEFile*> PEFile::moduleList_namekey;
std::vector<PEFile*> PEFile::LoadedModuleArray;

PEFile* PEFile::FindModule(uintptr_t ptr) {
    std::shared_lock<std::shared_mutex> lock(g_mod_list_mutex);
    for (size_t i = 0; i < LoadedModuleArray.size(); i++) {
        uint64_t Base = LoadedModuleArray[i]->GetMappedImageBase();
        uint64_t Size = LoadedModuleArray[i]->GetVirtualSize();
        if (Base <= ptr && (ptr - Base) < Size)
            return LoadedModuleArray[i];
    }
    return 0;
}

PEFile* PEFile::FindModule(std::string name) {
    for (auto& c : name)
        c = (char)tolower((unsigned char)c);

    std::shared_lock<std::shared_mutex> lock(g_mod_list_mutex);
    auto it = moduleList_namekey.find(name);
    if (it != moduleList_namekey.end()) {
        return it->second;
    }
    return 0;
}

void PEFile::ClearLoadedModules() {
    std::unique_lock<std::shared_mutex> lock(g_mod_list_mutex);
    for (PEFile* mod : LoadedModuleArray) {
        delete mod;
    }
    LoadedModuleArray.clear();
    moduleList_namekey.clear();
}

bool PEFile::ParseForwarderString(const std::string& forwarder, std::string& outModule, std::string& outExport) {
    outModule.clear();
    outExport.clear();
    const size_t dot = forwarder.rfind('.');
    if (dot == std::string::npos || dot == 0 || dot + 1 >= forwarder.size()) {
        return false;
    }
    std::string mod = forwarder.substr(0, dot);
    std::string exp = forwarder.substr(dot + 1);
    for (char& ch : mod) {
        ch = (char)tolower((unsigned char)ch);
    }
    const size_t extDot = mod.rfind('.');
    if (extDot == std::string::npos) {
        mod += ".dll";
    }
    outModule = std::move(mod);
    outExport = std::move(exp);
    return !outModule.empty() && !outExport.empty();
}

PEFile::~PEFile() {
    if (shadow_buffer) {
        _aligned_free(shadow_buffer);
        shadow_buffer = nullptr;
    }
    if (mapped_buffer) {
        _aligned_free(mapped_buffer);
        mapped_buffer = nullptr;
    }
}

bool PEFile::MapFromFile(const std::string& path) {
    HANDLE hFile = CreateFileA(
        path.c_str(),
        GENERIC_READ,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr,
        OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL,
        nullptr);
    if (hFile == INVALID_HANDLE_VALUE) {
        return false;
    }
    struct FileHandleGuard {
        HANDLE hFile = INVALID_HANDLE_VALUE;
        HANDLE hMap = nullptr;
        const uint8_t* view = nullptr;
        ~FileHandleGuard() {
            if (view) UnmapViewOfFile(view);
            if (hMap) CloseHandle(hMap);
            if (hFile != INVALID_HANDLE_VALUE) CloseHandle(hFile);
        }
    } guard{ hFile, nullptr, nullptr };

    LARGE_INTEGER liSize{};
    if (!GetFileSizeEx(hFile, &liSize) || liSize.QuadPart < static_cast<LONGLONG>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const size_t fileSize = static_cast<size_t>(liSize.QuadPart);
    guard.hMap = CreateFileMappingA(hFile, nullptr, PAGE_READONLY, 0, 0, nullptr);
    if (!guard.hMap) {
        return false;
    }
    guard.view = static_cast<const uint8_t*>(MapViewOfFile(guard.hMap, FILE_MAP_READ, 0, 0, 0));
    if (!guard.view) {
        return false;
    }
    const uint8_t* rawData = guard.view;

    const auto* dos = reinterpret_cast<const IMAGE_DOS_HEADER*>(rawData);
    if (dos->e_magic != IMAGE_DOS_SIGNATURE || dos->e_lfanew < static_cast<LONG>(sizeof(IMAGE_DOS_HEADER))) {
        return false;
    }
    const uint64_t ntOff = static_cast<uint64_t>(dos->e_lfanew);
    if (ntOff > fileSize || sizeof(IMAGE_NT_HEADERS64) > fileSize - ntOff) {
        return false;
    }
    const auto* nt = reinterpret_cast<const IMAGE_NT_HEADERS64*>(rawData + ntOff);
    if (nt->Signature != IMAGE_NT_SIGNATURE) {
        return false;
    }
    if (nt->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64) {
        return false;
    }
    if (nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return false;
    }
    const uint64_t sizeOfImage = nt->OptionalHeader.SizeOfImage;
    const uint64_t sizeOfHeaders = nt->OptionalHeader.SizeOfHeaders;
    if (sizeOfImage == 0 || sizeOfImage > 0x20000000ULL || sizeOfHeaders > sizeOfImage) {
        return false;
    }
    const uint64_t secOff = ntOff + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) + nt->FileHeader.SizeOfOptionalHeader;
    const uint64_t numSecs = nt->FileHeader.NumberOfSections;
    if (secOff > fileSize || numSecs * sizeof(IMAGE_SECTION_HEADER) > fileSize - secOff) {
        return false;
    }

    const size_t alignedSize = static_cast<size_t>((sizeOfImage + 0xFFFULL) & ~0xFFFULL);
    auto* buf = static_cast<unsigned char*>(_aligned_malloc(alignedSize, 0x1000));
    if (!buf) {
        return false;
    }
    memset(buf, 0, alignedSize);

    const size_t hdrCopy = (std::min)({ static_cast<size_t>(sizeOfHeaders), fileSize, alignedSize });
    memcpy(buf, rawData, hdrCopy);

    const auto* secs = reinterpret_cast<const IMAGE_SECTION_HEADER*>(rawData + secOff);
    for (uint64_t i = 0; i < numSecs; ++i) {
        const uint64_t va = secs[i].VirtualAddress;
        const uint64_t rawPtr = secs[i].PointerToRawData;
        const uint64_t rawSz = secs[i].SizeOfRawData;
        if (rawSz == 0 || rawPtr == 0 || va >= alignedSize || rawPtr >= fileSize) {
            continue;
        }
        const uint64_t maxFromFile = static_cast<uint64_t>(fileSize) - rawPtr;
        const uint64_t maxInImg = static_cast<uint64_t>(alignedSize) - va;
        const size_t copySz = static_cast<size_t>((std::min)({ rawSz, maxFromFile, maxInImg }));
        if (copySz > 0) {
            memcpy(buf + va, rawData + rawPtr, copySz);
        }
    }

    mapped_buffer = buf;
    aligned_mapped_size = alignedSize;
    isManualMapped = true;
    return true;
}

void PEFile::ParseHeader() {
    pDosHeader = (PIMAGE_DOS_HEADER)mapped_buffer;
    pNtHeaders = nullptr;
    pOptionalHeader = nullptr;
    pImageFileHeader = nullptr;
    pImageSectionHeader = nullptr;
    if (!pDosHeader || pDosHeader->e_magic != IMAGE_DOS_SIGNATURE ||
        pDosHeader->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint64_t)pDosHeader->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > aligned_mapped_size) {
        virtual_size = 0;
        return;
    }
    pNtHeaders = (PIMAGE_NT_HEADERS)((uintptr_t)mapped_buffer + pDosHeader->e_lfanew);
    if (pNtHeaders->Signature != IMAGE_NT_SIGNATURE ||
        pNtHeaders->FileHeader.Machine != IMAGE_FILE_MACHINE_AMD64 ||
        pNtHeaders->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        pNtHeaders = nullptr;
        virtual_size = 0;
        return;
    }
    pOptionalHeader = &pNtHeaders->OptionalHeader;
    pImageFileHeader = &pNtHeaders->FileHeader;
    pImageSectionHeader = (PIMAGE_SECTION_HEADER)((uintptr_t)pImageFileHeader + sizeof(IMAGE_FILE_HEADER) + pImageFileHeader->SizeOfOptionalHeader);

    virtual_size = pOptionalHeader->SizeOfImage;
    imagebase = pOptionalHeader->ImageBase;
    entrypoint = pOptionalHeader->AddressOfEntryPoint;
}

void PEFile::ParseSection() {

    sections.clear();
    if (!pImageFileHeader || !pImageSectionHeader || virtual_size == 0)
        return;

    const uint8_t* ImgEnd = (const uint8_t*)mapped_buffer + virtual_size;
    for (int i = 0; i < pImageFileHeader->NumberOfSections; i++) {
        if ((const uint8_t*)(&pImageSectionHeader[i] + 1) > ImgEnd)
            break;

        char RawName[32] = { 0 };
        strncpy_s(RawName, sizeof(RawName), (char*)pImageSectionHeader[i].Name, 8);

        SectionData data = { 0 };

        data.characteristics = pImageSectionHeader[i].Characteristics;
        data.virtual_address = pImageSectionHeader[i].VirtualAddress;
        data.virtual_size = pImageSectionHeader[i].Misc.VirtualSize;
        data.raw_size = pImageSectionHeader[i].SizeOfRawData;
        data.raw_address = pImageSectionHeader[i].PointerToRawData;

        if (RawName[0] == '\0') {
            sprintf_s(RawName, sizeof(RawName), ".sec%d", i);
        }

        std::string FinalName = RawName;
        int Suffix = 0;
        while (sections.contains(FinalName)) {
            Suffix++;
            FinalName = std::string(RawName) + std::to_string(Suffix);
        }

        sections.insert(std::pair(FinalName, data));
    }
}

void PEFile::ParseImport() {
    if (!pNtHeaders || virtual_size == 0)
        return;
    uint32_t ImpRva = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    uint32_t ImpSize = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (ImpRva == 0 || ImpSize < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        ImpRva >= virtual_size || sizeof(IMAGE_IMPORT_DESCRIPTOR) > virtual_size - ImpRva)
        return;

    PIMAGE_IMPORT_DESCRIPTOR pImageImportDescriptor
        = makepointer<PIMAGE_IMPORT_DESCRIPTOR>(mapped_buffer, ImpRva);
    const uint8_t* ImgEnd = (const uint8_t*)mapped_buffer + virtual_size;
    const size_t MaxDescs = ImpSize / sizeof(IMAGE_IMPORT_DESCRIPTOR);

    for (size_t DescIdx = 0;
         DescIdx < MaxDescs && (const uint8_t*)(pImageImportDescriptor + 1) <= ImgEnd && pImageImportDescriptor->Name;
         ++DescIdx, ++pImageImportDescriptor) {
        if (pImageImportDescriptor->Name >= virtual_size || pImageImportDescriptor->FirstThunk >= virtual_size)
            continue;
        uint32_t OrigRva = pImageImportDescriptor->OriginalFirstThunk
            ? pImageImportDescriptor->OriginalFirstThunk
            : pImageImportDescriptor->FirstThunk;
        if (OrigRva >= virtual_size)
            continue;

        PCHAR pDllName = makepointer<PCHAR>(mapped_buffer, pImageImportDescriptor->Name);
        size_t MaxDllLen = (size_t)(virtual_size - pImageImportDescriptor->Name);
        size_t DllNameLen = strnlen(pDllName, MaxDllLen);
        if (DllNameLen == 0 || DllNameLen == MaxDllLen)
            continue;
        std::string DllNameStr(pDllName, DllNameLen);
        PIMAGE_THUNK_DATA pOriginalThunk = makepointer<PIMAGE_THUNK_DATA>(mapped_buffer, OrigRva);
        uint64_t iatThunkRva = pImageImportDescriptor->FirstThunk;

        for (; (const uint8_t*)(pOriginalThunk + 1) <= ImgEnd &&
               iatThunkRva + sizeof(IMAGE_THUNK_DATA) <= virtual_size &&
               pOriginalThunk->u1.AddressOfData;
             pOriginalThunk++, iatThunkRva += sizeof(IMAGE_THUNK_DATA)) {
            ImportData id;
            id.library = DllNameStr;
            id.rva = iatThunkRva;

            if (IMAGE_SNAP_BY_ORDINAL(pOriginalThunk->u1.Ordinal)) {
                uint64_t ord = IMAGE_ORDINAL(pOriginalThunk->u1.Ordinal);
                id.name = "#" + std::to_string(ord);
            } else {
                uint64_t ByNameRva = pOriginalThunk->u1.AddressOfData;
                if (ByNameRva + 3 >= virtual_size)
                    break;
                PIMAGE_IMPORT_BY_NAME pImageImportByName = makepointer<PIMAGE_IMPORT_BY_NAME>(mapped_buffer, ByNameRva);
                size_t MaxLen = (size_t)(virtual_size - (ByNameRva + 2));
                size_t NameLen = strnlen(pImageImportByName->Name, MaxLen);
                if (NameLen == 0 || NameLen == MaxLen)
                    break;
                id.name.assign(pImageImportByName->Name, NameLen);
            }

            imports_rvakey.insert(std::pair(id.rva, id));
            imports_namekey.insert(std::pair(id.name, id));
        }
    }
}

void PEFile::EnsureExportsParsed() const {
    if (exportsParsed)
        return;
    std::lock_guard<std::mutex> lock(exportMutex);
    if (!exportsParsed) {
        ParseExport();
        exportsParsed = true;
    }
}

void PEFile::ParseExport() const {
    if (!pNtHeaders || virtual_size == 0)
        return;
    uint32_t ExportDirRva = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress;
    uint32_t ExportDirSize = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].Size;
    if (ExportDirRva == 0 || ExportDirSize < sizeof(IMAGE_EXPORT_DIRECTORY) ||
        ExportDirRva >= virtual_size || sizeof(IMAGE_EXPORT_DIRECTORY) > virtual_size - ExportDirRva)
        return;

    const uint64_t ExportDirEnd = (std::min<uint64_t>)((uint64_t)ExportDirRva + (uint64_t)ExportDirSize, virtual_size);
    PIMAGE_EXPORT_DIRECTORY pImageExportDescriptor
        = (PIMAGE_EXPORT_DIRECTORY)(reinterpret_cast<uint64_t>(mapped_buffer) + ExportDirRva);
    if (!pImageExportDescriptor->NumberOfFunctions ||
        !pImageExportDescriptor->AddressOfFunctions ||
        pImageExportDescriptor->AddressOfFunctions >= virtual_size)
        return;

    uint64_t MaxFuncs = (virtual_size - pImageExportDescriptor->AddressOfFunctions) / sizeof(DWORD);
    DWORD NumFuncs = (pImageExportDescriptor->NumberOfFunctions <= MaxFuncs)
        ? pImageExportDescriptor->NumberOfFunctions
        : (DWORD)MaxFuncs;
    if (NumFuncs == 0)
        return;

    PDWORD fAddr = (PDWORD)((LPBYTE)mapped_buffer + pImageExportDescriptor->AddressOfFunctions);
    std::vector<bool> HasNamedOrdinal(NumFuncs, false);
    exports_namekey.reserve(static_cast<size_t>(NumFuncs) + static_cast<size_t>(pImageExportDescriptor->NumberOfNames));
    exports_rvakey.reserve(static_cast<size_t>(NumFuncs));

    auto ReadForwarderBounded = [&](uint32_t FuncRva) -> std::string {
        if (FuncRva < ExportDirRva || (uint64_t)FuncRva >= ExportDirEnd)
            return {};
        const char* RawFwd = (const char*)((LPBYTE)mapped_buffer + FuncRva);
        const size_t MaxFwdLen = (size_t)(ExportDirEnd - (uint64_t)FuncRva);
        const size_t FwdLen = strnlen(RawFwd, MaxFwdLen);
        if (FwdLen == 0 || FwdLen == MaxFwdLen)
            return {};
        return std::string(RawFwd, FwdLen);
    };

    if (pImageExportDescriptor->NumberOfNames > 0 &&
        pImageExportDescriptor->AddressOfNames > 0 &&
        pImageExportDescriptor->AddressOfNameOrdinals > 0 &&
        pImageExportDescriptor->AddressOfNames < virtual_size &&
        pImageExportDescriptor->AddressOfNameOrdinals < virtual_size) {
        uint64_t MaxNamesByRva = (virtual_size - pImageExportDescriptor->AddressOfNames) / sizeof(DWORD);
        uint64_t MaxOrdsByRva  = (virtual_size - pImageExportDescriptor->AddressOfNameOrdinals) / sizeof(WORD);
        uint64_t MaxValidNames = (MaxNamesByRva < MaxOrdsByRva) ? MaxNamesByRva : MaxOrdsByRva;
        DWORD NumNames = (pImageExportDescriptor->NumberOfNames <= MaxValidNames)
            ? pImageExportDescriptor->NumberOfNames
            : (DWORD)MaxValidNames;

        PDWORD fNames = (PDWORD)((LPBYTE)mapped_buffer + pImageExportDescriptor->AddressOfNames);
        PWORD fOrd = (PWORD)((LPBYTE)mapped_buffer + pImageExportDescriptor->AddressOfNameOrdinals);

        for (DWORD i = 0; i < NumNames; i++) {
            WORD OrdIdx = fOrd[i];
            if (OrdIdx >= NumFuncs)
                continue;
            DWORD NameRva = fNames[i];
            if (NameRva == 0 || NameRva >= virtual_size)
                continue;
            uint32_t FuncRva = fAddr[OrdIdx];
            if (FuncRva == 0 || FuncRva >= virtual_size)
                continue;

            const char* RawName = (const char*)((LPBYTE)mapped_buffer + NameRva);
            size_t MaxStrLen = (size_t)(virtual_size - NameRva);
            size_t NameLen = strnlen(RawName, MaxStrLen);
            if (NameLen == 0 || NameLen == MaxStrLen)
                continue;

            std::string FuncName(RawName, NameLen);
            std::string OrdName = "#" + std::to_string(pImageExportDescriptor->Base + OrdIdx);
            if (FuncRva >= ExportDirRva && (uint64_t)FuncRva < ExportDirEnd) {
                std::string Fwd = ReadForwarderBounded(FuncRva);
                if (!Fwd.empty()) {
                    forwarded_exports_namekey.try_emplace(FuncName, Fwd);
                    forwarded_exports_namekey.try_emplace(OrdName, std::move(Fwd));
                }
                continue;
            }

            HasNamedOrdinal[OrdIdx] = true;
            exports_namekey.try_emplace(OrdName, FuncRva);
            exports_namekey.emplace(FuncName, FuncRva);
            exports_rvakey.emplace(FuncRva, std::move(FuncName));
        }
    }

    for (DWORD OrdIdx = 0; OrdIdx < NumFuncs; ++OrdIdx) {
        uint32_t FuncRva = fAddr[OrdIdx];
        if (FuncRva == 0 || FuncRva >= virtual_size)
            continue;
        if (HasNamedOrdinal[OrdIdx])
            continue;
        std::string OrdName = "#" + std::to_string(pImageExportDescriptor->Base + OrdIdx);
        if (FuncRva >= ExportDirRva && (uint64_t)FuncRva < ExportDirEnd) {
            std::string Fwd = ReadForwarderBounded(FuncRva);
            if (!Fwd.empty()) {
                forwarded_exports_namekey.try_emplace(OrdName, std::move(Fwd));
            }
            continue;
        }
        exports_namekey.try_emplace(OrdName, FuncRva);
        exports_rvakey.try_emplace(FuncRva, std::move(OrdName));
    }
}

PEFile::PEFile(std::string filename, std::string name, uintmax_t size) {
    if (size) {
        if (MapFromFile(filename)) {
            this->isExecutable = false;
            this->filename = filename;
            this->name = name;

            ParseHeader();
            ParseSection();
        }
    }
}

void PEFile::ResolveImport() {
    if (!pNtHeaders || virtual_size == 0)
        return;
    uint32_t ImpRva = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].VirtualAddress;
    uint32_t ImpSize = pNtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT].Size;
    if (ImpRva == 0 || ImpSize < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        ImpRva >= virtual_size || sizeof(IMAGE_IMPORT_DESCRIPTOR) > virtual_size - ImpRva)
        return;

    PIMAGE_IMPORT_DESCRIPTOR pImageImportDescriptor
        = makepointer<PIMAGE_IMPORT_DESCRIPTOR>(mapped_buffer, ImpRva);
    const uint8_t* ImgEnd = (const uint8_t*)mapped_buffer + virtual_size;
    const size_t MaxDescs = ImpSize / sizeof(IMAGE_IMPORT_DESCRIPTOR);

    for (size_t DescIdx = 0;
         DescIdx < MaxDescs && (const uint8_t*)(pImageImportDescriptor + 1) <= ImgEnd && pImageImportDescriptor->Name;
         ++DescIdx, ++pImageImportDescriptor) {
        if (pImageImportDescriptor->Name >= virtual_size || pImageImportDescriptor->FirstThunk >= virtual_size)
            continue;

        const char* RawDllName = makepointer<const char*>(mapped_buffer, pImageImportDescriptor->Name);
        size_t MaxDllLen = (size_t)(virtual_size - pImageImportDescriptor->Name);
        size_t DllNameLen = strnlen(RawDllName, MaxDllLen);
        if (DllNameLen == 0 || DllNameLen == MaxDllLen)
            continue;
        std::string DllName(RawDllName, DllNameLen);
        std::string LowerDllName = DllName;
        for (char& ch : LowerDllName)
            ch = (char)tolower((unsigned char)ch);

        PEFile* importModule = nullptr;
        {
            std::shared_lock<std::shared_mutex> lock(g_mod_list_mutex);
            auto it = moduleList_namekey.find(LowerDllName);
            if (it != moduleList_namekey.end()) {
                importModule = it->second;
            }
        }
        if (!importModule) {
            Logger::Log("{CYN}Loading %s...{RESET}\n", DllName.c_str());
            std::error_code ec;
            std::string candidate = g_import_search_dir + DllName;
            if (!std::filesystem::exists(candidate, ec)) {
                const std::string drv_rel = std::string("drivers\\") + DllName;
                const std::string sys_drv = GetSystem32FilePathLocal(drv_rel.c_str());
                const std::string sys_dir = GetSystem32FilePathLocal(DllName.c_str());
                if (std::filesystem::exists(sys_drv, ec)) {
                    candidate = sys_drv;
                } else if (std::filesystem::exists(sys_dir, ec)) {
                    candidate = sys_dir;
                }
            }
            importModule = PEFile::Open(candidate, DllName);
        }
        if (!importModule) {
            Logger::Log("{YEL}Skipping unresolved host import module %s{RESET}\n", DllName.c_str());
            continue;
        }
        auto modulebase = importModule->GetMappedImageBase();
        PIMAGE_THUNK_DATA pOriginalThunk = NULL;
        uint32_t OrigRva = pImageImportDescriptor->OriginalFirstThunk
            ? pImageImportDescriptor->OriginalFirstThunk
            : pImageImportDescriptor->FirstThunk;
        if (OrigRva >= virtual_size || pImageImportDescriptor->FirstThunk >= virtual_size)
            continue;
        pOriginalThunk = makepointer<PIMAGE_THUNK_DATA>(mapped_buffer, OrigRva);

        PIMAGE_THUNK_DATA pIATThunk = makepointer<PIMAGE_THUNK_DATA>(mapped_buffer, pImageImportDescriptor->FirstThunk);
        for (; (const uint8_t*)(pOriginalThunk + 1) <= ImgEnd &&
               (const uint8_t*)(pIATThunk + 1) <= ImgEnd &&
               pOriginalThunk->u1.AddressOfData;
             pOriginalThunk++, pIATThunk++) {
            if (IMAGE_SNAP_BY_ORDINAL(pOriginalThunk->u1.Ordinal)) {
                uint64_t ord = IMAGE_ORDINAL(pOriginalThunk->u1.Ordinal);
                uint64_t resolvedRva = importModule->GetExport("#" + std::to_string(ord));
                pIATThunk->u1.Function = resolvedRva ? (modulebase + resolvedRva) : 0;
            } else {
                uint64_t ByNameRva = pOriginalThunk->u1.AddressOfData;
                if (ByNameRva + 3 >= virtual_size)
                    break;
                PIMAGE_IMPORT_BY_NAME pImageImportByName = makepointer<PIMAGE_IMPORT_BY_NAME>(mapped_buffer, ByNameRva);
                size_t MaxNameLen = (size_t)(virtual_size - (ByNameRva + 2));
                size_t NameLen = strnlen(pImageImportByName->Name, MaxNameLen);
                if (NameLen == 0 || NameLen == MaxNameLen)
                    break;
                uint64_t expRva = importModule->GetExport(std::string(pImageImportByName->Name, NameLen));
                pIATThunk->u1.Function = expRva ? (modulebase + expRva) : 0;
            }
        }
    }
}

uint64_t PEFile::GetImageBase() { return imagebase; }

uint64_t PEFile::GetMappedImageBase() { return (uint64_t)mapped_buffer; }

uint64_t PEFile::GetVirtualSize() { return virtual_size; }

ImportData* PEFile::GetImport(std::string name) {
    if (!importsParsed) {
        importsParsed = true;
        ParseImport();
    }
    auto it = imports_namekey.find(name);
    if (it != imports_namekey.end()) {
        return &it->second;
    }
    return 0;
}

ImportData* PEFile::GetImport(uint64_t rva) {
    if (!importsParsed) {
        importsParsed = true;
        ParseImport();
    }
    auto it = imports_rvakey.find(rva);
    if (it != imports_rvakey.end()) {
        return &it->second;
    }
    return 0;
}

uint64_t PEFile::GetExport(std::string name) {
    if (name.empty())
        return 0;
    EnsureExportsParsed();
    auto it = exports_namekey.find(name);
    if (it != exports_namekey.end()) {
        return it->second;
    }
    return 0;
}

const char* PEFile::GetExport(uint64_t rva) {
    EnsureExportsParsed();
    auto it = exports_rvakey.find(rva);
    if (it != exports_rvakey.end()) {
        return it->second.c_str();
    }
    return 0;
}

std::string PEFile::GetForwardedExport(const std::string& name) const {
    if (name.empty())
        return {};
    EnsureExportsParsed();
    auto it = forwarded_exports_namekey.find(name);
    if (it != forwarded_exports_namekey.end()) {
        return it->second;
    }
    return {};
}

const std::unordered_map<std::string, std::string>& PEFile::GetAllForwardedExports() const {
    EnsureExportsParsed();
    return forwarded_exports_namekey;
}

const std::unordered_map<uint64_t, std::string>& PEFile::GetAllExports() {
    EnsureExportsParsed();
    return exports_rvakey;
}

uintmax_t PEFile::GetEP() { return entrypoint; }

__forceinline uint64_t find_pattern(uint64_t start, size_t size, const uint8_t* binary, size_t len) {
    if (!start || !binary || len == 0 || size < len)
        return 0;
    size_t bin_len = len;
    auto memory = (const uint8_t*)(start);

    for (size_t cur_offset = 0; cur_offset <= (size - bin_len); cur_offset++) {
        auto has_match = true;
        for (size_t pos_offset = 0; pos_offset < bin_len; pos_offset++) {
            if (binary[pos_offset] != 0 && memory[cur_offset + pos_offset] != binary[pos_offset]) {
                has_match = false;
                break;
            }
        }

        if (has_match)
            return start + cur_offset;
    }

    return 0;
}

using RtlInsertInvertedFunctionTable = int(__fastcall*)(PVOID BaseAddress, uintmax_t uImageSize);

void PEFile::SetExecutable(bool isExecutable) {
    this->isExecutable = isExecutable;
    auto sym = symparser::find_symbol(GetSystem32FilePathLocal("ntdll.dll"), "RtlInsertInvertedFunctionTable");
    if (!sym || !sym->rva) {
        Logger::Log("{YEL}PEFile::SetExecutable: RtlInsertInvertedFunctionTable symbol unavailable; skipping host inverted table registration{RESET}\n");
        return;
    }
    auto rtlinsert = reinterpret_cast<RtlInsertInvertedFunctionTable>((uint64_t)GetModuleHandleA("ntdll.dll") + sym->rva);
    rtlinsert(mapped_buffer, virtual_size);
}

void PEFile::CreateShadowBuffer() {
    if (!mapped_buffer || virtual_size == 0)
        return;
    shadow_buffer = (unsigned char*)_aligned_malloc(this->GetVirtualSize(), 0x10000);
    if (!shadow_buffer)
        return;
    memcpy(shadow_buffer, mapped_buffer, this->GetVirtualSize());
    if (isManualMapped) {
        return;
    }
    DWORD oldProtect = 0;
    auto sections = this->sections;
    for (auto section = sections.begin(); section != sections.end(); section++) {
        auto sectionName = section->first;
        auto sectionData = section->second;
        if (sectionData.characteristics & 0x80000000 || sectionData.characteristics & 0x40000000) {
            if (sectionName != ".edata") {
                Logger::Log("{CYN}Hooking READ/WRITE %s of %s{RESET}\n", sectionName.c_str(), this->name.c_str());
                VirtualProtect(mapped_buffer + sectionData.virtual_address, sectionData.virtual_size, PAGE_NOACCESS, &oldProtect);
            }
        }

        if ((sectionData.characteristics & 0x20000000) || (sectionData.characteristics & 0x00000020)) {
            Logger::Log("{CYN}Hooking EXECUTE %s of %s{RESET}\n", sectionName.c_str(), this->name.c_str());
            VirtualProtect(mapped_buffer + sectionData.virtual_address, sectionData.virtual_size, PAGE_READONLY, &oldProtect);
        }
    }
}

uintptr_t PEFile::GetShadowBuffer() { return (uintptr_t)shadow_buffer; }
void PEFile::SetPermission() {
    for (int i = 0; i < LoadedModuleArray.size(); i++) {
        if (!LoadedModuleArray[i]->isExecutable) {
            LoadedModuleArray[i]->CreateShadowBuffer();
        }
    }
}

PEFile* PEFile::Open(std::string path, std::string name) {
    std::error_code Ec;
    auto size = std::filesystem::file_size(path, Ec);
    if (Ec || size == 0) {
        Logger::Log("{RED}Failed to get file size for: %s{RESET}\n", path.c_str());
        return 0;
    }

    auto loadedModule = new PEFile(path, name, size);
    if (!loadedModule->GetMappedImageBase() || loadedModule->GetVirtualSize() == 0) {
        Logger::Log("{RED}Failed to map PE image: %s{RESET}\n", path.c_str());
        delete loadedModule;
        return nullptr;
    }
    loadedModule->isExecutable = false;
    for (auto& c : name)
        c = (char)tolower((unsigned char)c);
    {
        std::unique_lock<std::shared_mutex> lock(g_mod_list_mutex);
        LoadedModuleArray.push_back(loadedModule);
        moduleList_namekey.insert(std::pair(name, loadedModule));
    }

    return loadedModule;
}