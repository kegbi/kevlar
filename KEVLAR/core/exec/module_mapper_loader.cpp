#include "include/unaligned_io.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/loader/environment.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "host/providers/provider.h"
#include <Logger/Logger.h>
#include <PEMapper/pefile.h>
#include <algorithm>
#include <cctype>
#include <cstring>
#include <unordered_set>
#include <vector>

namespace {

constexpr uint64_t kDefaultSecurityCookie = 0x00002B992DDFA232ULL;
constexpr uint64_t kCookie48BitMask = 0x0000FFFFFFFFFFFFULL;
constexpr int kMaxForwarderDepth = 8;

struct ImgDelayDescrRaw {
    uint32_t grAttrs;
    uint32_t rvaDLLName;
    uint32_t rvaHmod;
    uint32_t rvaIAT;
    uint32_t rvaINT;
    uint32_t rvaBoundIAT;
    uint32_t rvaUnloadIAT;
    uint32_t dwTimeStamp;
};

std::unordered_map<std::string, std::pair<PEFile*, uint64_t>> gLowerModCache;
size_t gLowerModCacheCount = 0;

std::string ToLowerCopy(std::string S) {
    for (char& C : S) {
        C = (char)tolower((unsigned char)C);
    }
    return S;
}

void EnsureLowerModCache() {
    if (gLowerModCacheCount == UnicornEmu::MappedSysMods.size() && !UnicornEmu::MappedSysMods.empty()) {
        return;
    }
    gLowerModCache.clear();
    gLowerModCache.reserve(UnicornEmu::MappedSysMods.size());
    for (const auto& Mod : UnicornEmu::MappedSysMods) {
        gLowerModCache.try_emplace(ToLowerCopy(Mod.Name), Mod.Pe, Mod.UcBase);
    }
    gLowerModCacheCount = UnicornEmu::MappedSysMods.size();
}

uint64_t DeriveNonDefaultCookie(uint64_t UcBase) {
    uint64_t Seed = UcBase ^ 0x00009E3779B97F4AULL ^ (uint64_t)GetCurrentProcessId();
    Seed ^= (Seed >> 17);
    Seed *= 0xBF58476D1CE4E5B9ULL;
    Seed ^= (Seed >> 31);
    uint64_t Cookie = Seed & kCookie48BitMask;
    if (Cookie == 0 || Cookie == kDefaultSecurityCookie) {
        Cookie = 0x000041C64E6D3B2BULL;
    }
    return Cookie;
}

bool ResolveExportRecursive(
    const std::string& DllName,
    const std::string& FuncOrOrdName,
    std::string& OutResolvedModLower,
    std::string& OutResolvedFuncName,
    uint64_t& OutTargetUcAddr,
    int Depth,
    std::unordered_set<std::string>& Visited)
{
    OutResolvedModLower.clear();
    OutResolvedFuncName.clear();
    OutTargetUcAddr = 0;

    if (Depth > kMaxForwarderDepth || DllName.empty() || FuncOrOrdName.empty()) {
        return false;
    }

    const std::string LowerDll = UnicornEmu::MapSystemDllAlias(ToLowerCopy(DllName));
    const std::string VisitKey = LowerDll + "!" + ToLowerCopy(FuncOrOrdName);
    if (!Visited.insert(VisitKey).second) {
        Logger::Log("{YEL}ResolveExport: forwarder cycle detected at %s{RESET}\n", VisitKey.c_str());
        return false;
    }

    PEFile* Pe = nullptr;
    uint64_t TargetUcBase = 0;
    EnsureLowerModCache();
    if (auto MIt = gLowerModCache.find(LowerDll); MIt != gLowerModCache.end()) {
        Pe = MIt->second.first;
        TargetUcBase = MIt->second.second;
    }
    if (!Pe) {
        Pe = PEFile::FindModule(LowerDll);
    }

    if (!Pe) {
        return false;
    }

    const std::string Forwarder = Pe->GetForwardedExport(FuncOrOrdName);
    if (!Forwarder.empty()) {
        std::string NextMod;
        std::string NextExp;
        if (PEFile::ParseForwarderString(Forwarder, NextMod, NextExp)) {
            if (ResolveExportRecursive(NextMod, NextExp, OutResolvedModLower, OutResolvedFuncName,
                    OutTargetUcAddr, Depth + 1, Visited)) {
                return true;
            }
            OutResolvedModLower = UnicornEmu::MapSystemDllAlias(ToLowerCopy(NextMod));
            OutResolvedFuncName = NextExp;
            OutTargetUcAddr = 0;
            return true;
        }
        return false;
    }

    const uint64_t ExpRva = Pe->GetExport(FuncOrOrdName);
    if (!ExpRva) {
        return false;
    }

    OutResolvedModLower = LowerDll;
    if (FuncOrOrdName[0] == '#') {
        const char* CanonicalName = Pe->GetExport(ExpRva);
        if (CanonicalName && CanonicalName[0] != '\0' && CanonicalName[0] != '#') {
            OutResolvedFuncName = CanonicalName;
        } else {
            OutResolvedFuncName = FuncOrOrdName;
        }
    } else {
        OutResolvedFuncName = FuncOrOrdName;
    }
    OutTargetUcAddr = TargetUcBase ? (TargetUcBase + ExpRva) : 0;
    return true;
}

uint64_t LookupProviderNoSentinelLock(
    const std::string& LowerDll,
    const std::string& FuncName,
    bool& OutIsData,
    PVOID& OutFuncPtr)
{
    OutIsData = false;
    OutFuncPtr = nullptr;

    const std::string Qualified = LowerDll + "!" + FuncName;
    std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);

    if (auto DIt = Provider::data_providers.find(Qualified); DIt != Provider::data_providers.end()) {
        OutIsData = true;
        return (uint64_t)DIt->second;
    }
    if (auto DIt = Provider::data_providers.find(FuncName); DIt != Provider::data_providers.end()) {
        OutIsData = true;
        return (uint64_t)DIt->second;
    }
    if (auto FIt = Provider::function_providers.find(Qualified); FIt != Provider::function_providers.end()) {
        OutFuncPtr = FIt->second;
        return 0;
    }
    if (auto FIt = Provider::function_providers.find(FuncName); FIt != Provider::function_providers.end()) {
        OutFuncPtr = FIt->second;
        return 0;
    }
    return 0;
}

} // namespace

std::string UnicornEmu::MapSystemDllAlias(const std::string& LowerDll) {
    if (LowerDll.find("ext-ms-win-fs-clfs-") == 0) return "clfs.sys";
    if (LowerDll.find("ext-ms-win-ntos-tm-") == 0) return "tm.sys";
    if (LowerDll.find("ext-ms-win-ntos-werkernel-") == 0) return "werkernel.sys";
    if (LowerDll.find("ext-ms-win-ntos-win32k-") == 0) return "win32k.sys";
    if (LowerDll.find("ext-ms-win-ntos-clipsp-") == 0) return "clipsp.sys";
    return LowerDll;
}

bool UnicornEmu::ResolveExportByNameOrOrdinal(
    const std::string& DllName,
    const std::string& FuncOrOrdName,
    std::string& OutResolvedModLower,
    std::string& OutResolvedFuncName,
    uint64_t& OutTargetUcAddr,
    int Depth)
{
    std::unordered_set<std::string> Visited;
    return ResolveExportRecursive(
        DllName, FuncOrOrdName, OutResolvedModLower, OutResolvedFuncName, OutTargetUcAddr, Depth, Visited);
}

uint64_t UnicornEmu::AllocateOrReuseSentinel(const char* Key, PVOID HostFunc, bool IsPassthrough) {
    if (!Key) {
        return 0;
    }
    std::unique_lock<std::shared_mutex> Guard(EngineLock);
    SentinelReuseKey Lookup{ std::string(Key), HostFunc, IsPassthrough };
    if (auto It = SentinelByKey.find(Lookup); It != SentinelByKey.end()) {
        return It->second;
    }
    return AllocateSentinelLocked(Key, HostFunc, IsPassthrough);
}

void UnicornEmu::ResolveDelayImports(PEFile* Module, uint64_t TargetBaseUc) {
    auto* UcHostBase = (uint8_t*)UnicornMem::UcToHost(TargetBaseUc);
    if (!UcHostBase) {
        return;
    }

    auto* Dos = (PIMAGE_DOS_HEADER)UcHostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE || Dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER)) {
        return;
    }
    auto* Nt = (PIMAGE_NT_HEADERS64)(UcHostBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }

    const uint64_t ImgSize = (Module && Module->GetVirtualSize() > 0)
        ? Module->GetVirtualSize()
        : (uint64_t)Nt->OptionalHeader.SizeOfImage;
    if (ImgSize < sizeof(IMAGE_NT_HEADERS64)) {
        return;
    }

    const auto& DelayDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DELAY_IMPORT];
    if (!DelayDir.VirtualAddress || DelayDir.Size < sizeof(ImgDelayDescrRaw) ||
        DelayDir.VirtualAddress >= ImgSize ||
        sizeof(ImgDelayDescrRaw) > ImgSize - DelayDir.VirtualAddress) {
        return;
    }

    const size_t MaxDescs = (std::min<size_t>)(
        DelayDir.Size / sizeof(ImgDelayDescrRaw),
        (size_t)((ImgSize - DelayDir.VirtualAddress) / sizeof(ImgDelayDescrRaw)));
    const auto* Descs = (const ImgDelayDescrRaw*)(UcHostBase + DelayDir.VirtualAddress);
    HMODULE Ntdll = GetModuleHandleA("ntdll.dll");

    int ResolvedCount = 0;
    int UnimplCount = 0;

    for (size_t D = 0; D < MaxDescs; ++D) {
        const ImgDelayDescrRaw& Desc = Descs[D];
        if (!Desc.rvaDLLName) {
            break;
        }
        if ((Desc.grAttrs & 1u) == 0u) {
            continue; // Skip non-RVA legacy descriptors
        }
        if (Desc.rvaDLLName >= ImgSize || Desc.rvaINT >= ImgSize || Desc.rvaIAT >= ImgSize) {
            continue;
        }

        const char* RawDll = (const char*)(UcHostBase + Desc.rvaDLLName);
        const size_t MaxDllLen = (size_t)(ImgSize - Desc.rvaDLLName);
        const size_t DllLen = strnlen(RawDll, MaxDllLen);
        if (DllLen == 0 || DllLen == MaxDllLen) {
            continue;
        }
        const std::string DllNameStr(RawDll, DllLen);
        const std::string LowerDll = MapSystemDllAlias(ToLowerCopy(DllNameStr));

        uint64_t IntRva = Desc.rvaINT;
        uint64_t IatRva = Desc.rvaIAT;

        for (; IntRva + sizeof(uint64_t) <= ImgSize && IatRva + sizeof(uint64_t) <= ImgSize;
               IntRva += sizeof(uint64_t), IatRva += sizeof(uint64_t)) {
            const uint64_t OrigVal = ReadLe<uint64_t>(UcHostBase + IntRva);
            if (OrigVal == 0) {
                break;
            }

            std::string LookupName;
            if (OrigVal & IMAGE_ORDINAL_FLAG64) {
                LookupName = "#" + std::to_string((unsigned)IMAGE_ORDINAL64(OrigVal));
            } else {
                const uint64_t ByNameRva = OrigVal & 0x7FFFFFFFULL;
                if (ByNameRva + 3 >= ImgSize) {
                    break;
                }
                const auto* Ibn = (const IMAGE_IMPORT_BY_NAME*)(UcHostBase + ByNameRva);
                const size_t MaxFnLen = (size_t)(ImgSize - (ByNameRva + 2));
                const size_t FnLen = strnlen(Ibn->Name, MaxFnLen);
                if (FnLen == 0 || FnLen == MaxFnLen) {
                    break;
                }
                LookupName.assign(Ibn->Name, FnLen);
            }

            std::string ResolvedModLower = LowerDll;
            std::string ResolvedFuncName = LookupName;
            uint64_t TargetUcAddr = 0;
            {
                std::string FwdMod;
                std::string FwdName;
                if (ResolveExportByNameOrOrdinal(DllNameStr, LookupName, FwdMod, FwdName, TargetUcAddr)) {
                    ResolvedModLower = FwdMod.empty() ? LowerDll : FwdMod;
                    ResolvedFuncName = FwdName.empty() ? LookupName : FwdName;
                }
            }

            bool IsData = false;
            PVOID FoundFunc = nullptr;
            uint64_t ResolvedAddr = LookupProviderNoSentinelLock(ResolvedModLower, ResolvedFuncName, IsData, FoundFunc);
            if (!IsData) {
                if (FoundFunc) {
                    ResolvedAddr = AllocateOrReuseSentinel(ResolvedFuncName.c_str(), FoundFunc, false);
                } else if (TargetUcAddr) {
                    ResolvedAddr = TargetUcAddr;
                } else {
                    PVOID NtdllAddr = Provider::IsSafeNtdllPassthrough(ResolvedFuncName.c_str())
                        ? (PVOID)GetProcAddress(Ntdll, ResolvedFuncName.c_str())
                        : nullptr;
                    if (NtdllAddr) {
                        ResolvedAddr = AllocateOrReuseSentinel(ResolvedFuncName.c_str(), NtdllAddr, true);
                    } else {
                        const std::string UnimplKey = ResolvedModLower + "!" + ResolvedFuncName;
                        ResolvedAddr = AllocateOrReuseSentinel(UnimplKey.c_str(), (PVOID)Provider::unimplemented_stub, false);
                        UnimplCount++;
                    }
                }
            }

            if (ResolvedAddr) {
                WriteLe<uint64_t>(UcHostBase + IatRva, static_cast<uint64_t>(ResolvedAddr));
                ResolvedCount++;
            }
        }
    }

    if (ResolvedCount > 0) {
        Logger::Log("{CYN}ResolveDelayImports: %d resolved (%d unimplemented stubs){RESET}\n",
            ResolvedCount, UnimplCount);
    }
}

void UnicornEmu::InitImageLoadConfig(uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, bool UpdateSecurityCookieProvider) {
    if (!HostBase || !UcBase || ModSize < sizeof(IMAGE_DOS_HEADER)) {
        return;
    }
    const auto* Dos = (const IMAGE_DOS_HEADER*)HostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE ||
        Dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > ModSize) {
        return;
    }
    const auto* Nt = (const IMAGE_NT_HEADERS64*)(HostBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }
    const auto& LcDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];
    if (!LcDir.VirtualAddress || (uint64_t)LcDir.VirtualAddress + sizeof(uint32_t) > ModSize) {
        return;
    }
    const uint32_t LcSize = ReadLe<uint32_t>(HostBase + LcDir.VirtualAddress);
    const uint64_t LcBase = LcDir.VirtualAddress;

    // SecurityCookie at +0x58
    if (LcSize >= 0x60u && LcBase + 0x60ULL <= ModSize) {
        const uint64_t CookieVa = ReadLe<uint64_t>(HostBase + LcBase + 0x58ULL);
        if (CookieVa >= UcBase && CookieVa + 8ULL <= UcBase + ModSize) {
            auto* CookieSlot = (uint64_t*)(HostBase + (CookieVa - UcBase));
            uint64_t CurVal = *CookieSlot;
            if (CurVal == 0 || CurVal == kDefaultSecurityCookie || (CurVal >> 48) != 0) {
                CurVal = DeriveNonDefaultCookie(UcBase);
                *CookieSlot = CurVal;
            }
            if (UpdateSecurityCookieProvider) {
                std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                Provider::data_providers["__security_cookie"] = (PVOID)CookieVa;
            }
            Logger::Log("{GRN}InitImageLoadConfig: SecurityCookie at 0x%llx = 0x%012llx{RESET}\n",
                (unsigned long long)CookieVa, (unsigned long long)CurVal);
        }
    }

    // GuardCFCheckFunctionPointer at +0x70
    if (LcSize >= 0x78u && LcBase + 0x78ULL <= ModSize) {
        const uint64_t CheckPtrVa = ReadLe<uint64_t>(HostBase + LcBase + 0x70ULL);
        if (CheckPtrVa >= UcBase && CheckPtrVa + 8ULL <= UcBase + ModSize) {
            WriteLe<uint64_t>(HostBase + (CheckPtrVa - UcBase), static_cast<uint64_t>(CFG_CHECK_STUB_UC));
            Logger::Log("{GRN}InitImageLoadConfig: GuardCFCheckFunctionPointer at 0x%llx -> 0x%llx{RESET}\n",
                (unsigned long long)CheckPtrVa, (unsigned long long)CFG_CHECK_STUB_UC);
        }
    }

    // GuardCFDispatchFunctionPointer at +0x78
    if (LcSize >= 0x80u && LcBase + 0x80ULL <= ModSize) {
        const uint64_t DispatchPtrVa = ReadLe<uint64_t>(HostBase + LcBase + 0x78ULL);
        if (DispatchPtrVa >= UcBase && DispatchPtrVa + 8ULL <= UcBase + ModSize) {
            WriteLe<uint64_t>(HostBase + (DispatchPtrVa - UcBase), static_cast<uint64_t>(CFG_DISPATCH_STUB_UC));
            Logger::Log("{GRN}InitImageLoadConfig: GuardCFDispatchFunctionPointer at 0x%llx -> 0x%llx{RESET}\n",
                (unsigned long long)DispatchPtrVa, (unsigned long long)CFG_DISPATCH_STUB_UC);
        }
    }
}

void UnicornEmu::ApplyPeSectionProtections(uc_engine* Uc, uint64_t UcBase, uint64_t AlignedImageSize, const uint8_t* HostBase, bool EnforceInUnicorn) {
    if (!Uc || !UcBase || !HostBase || AlignedImageSize < sizeof(IMAGE_DOS_HEADER)) {
        return;
    }
    const auto* Dos = (const IMAGE_DOS_HEADER*)HostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE ||
        Dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > AlignedImageSize) {
        return;
    }
    const auto* Nt = (const IMAGE_NT_HEADERS64*)(HostBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }

    const uint64_t SecOff = (uint64_t)Dos->e_lfanew + offsetof(IMAGE_NT_HEADERS64, OptionalHeader) +
        Nt->FileHeader.SizeOfOptionalHeader;
    const uint64_t NumSecs = Nt->FileHeader.NumberOfSections;
    if (SecOff > AlignedImageSize || NumSecs * sizeof(IMAGE_SECTION_HEADER) > AlignedImageSize - SecOff) {
        return;
    }

    const uint64_t NumPages = (AlignedImageSize + 0xFFFULL) / 0x1000ULL;
    if (NumPages == 0 || NumPages > 0x20000ULL) {
        return;
    }

    constexpr uint8_t kPermR = 1u;
    constexpr uint8_t kPermW = 2u;
    constexpr uint8_t kPermX = 4u;
    std::vector<uint8_t> PageFlags((size_t)NumPages, 0);

    const uint64_t HdrPages = (std::min<uint64_t>)(
        ((uint64_t)Nt->OptionalHeader.SizeOfHeaders + 0xFFFULL) / 0x1000ULL,
        NumPages);
    for (uint64_t P = 0; P < HdrPages; ++P) {
        PageFlags[(size_t)P] |= kPermR;
    }

    const auto* Secs = (const IMAGE_SECTION_HEADER*)(HostBase + SecOff);
    for (uint64_t I = 0; I < NumSecs; ++I) {
        const uint64_t Va = Secs[I].VirtualAddress;
        const uint64_t Span = (std::max<uint64_t>)(Secs[I].Misc.VirtualSize, Secs[I].SizeOfRawData);
        if (Span == 0 || Va >= AlignedImageSize) {
            continue;
        }
        const uint64_t ClampedEnd = (std::min<uint64_t>)(Va + Span, AlignedImageSize);
        const uint64_t FirstPage = Va / 0x1000ULL;
        const uint64_t LastPage = (ClampedEnd + 0xFFFULL) / 0x1000ULL;
        uint8_t Bits = 0;
        if (Secs[I].Characteristics & IMAGE_SCN_MEM_READ)    Bits |= kPermR;
        if (Secs[I].Characteristics & IMAGE_SCN_MEM_WRITE)   Bits |= kPermW;
        if (Secs[I].Characteristics & IMAGE_SCN_MEM_EXECUTE) Bits |= kPermX;
        for (uint64_t P = FirstPage; P < LastPage && P < NumPages; ++P) {
            PageFlags[(size_t)P] |= Bits;
        }
    }

    auto FlagsToUcProt = [](uint8_t F) -> uint32_t {
        if ((F & kPermX) && (F & kPermW)) return UC_PROT_ALL;
        if (F & kPermX) return UC_PROT_READ | UC_PROT_EXEC;
        if (F & kPermW) return UC_PROT_READ | UC_PROT_WRITE;
        if (F & kPermR) return UC_PROT_READ;
        return UC_PROT_NONE;
    };

    uint64_t RunStart = 0;
    uint32_t RunProt = FlagsToUcProt(PageFlags[0]);
    for (uint64_t P = 1; P <= NumPages; ++P) {
        const uint32_t CurProt = (P < NumPages) ? FlagsToUcProt(PageFlags[(size_t)P]) : 0xFFFFFFFFu;
        if (CurProt != RunProt) {
            const uint64_t RunSize = (P - RunStart) * 0x1000ULL;
            if (EnforceInUnicorn) {
                UnicornMem::SetPageProtection(Uc, UcBase + RunStart * 0x1000ULL, RunSize, RunProt);
            } else {
                UnicornMem::SetLogicalPageProtection(UcBase + RunStart * 0x1000ULL, RunSize, RunProt);
            }
            RunStart = P;
            RunProt = CurProt;
        }
    }
}

void UnicornEmu::ResolveNtoskrnlIat(uc_engine* Uc) {
    const SysModInfo* NtosMod = nullptr;
    for (const auto& Mod : MappedSysMods) {
        if (ToLowerCopy(Mod.Name).find("ntoskrnl") != std::string::npos) {
            NtosMod = &Mod;
            break;
        }
    }
    if (!NtosMod) return;

    auto* HostBase = (uint8_t*)UnicornMem::UcToHost(NtosMod->UcBase);
    if (!HostBase || NtosMod->Size < sizeof(IMAGE_DOS_HEADER)) return;

    auto* Dos = (PIMAGE_DOS_HEADER)HostBase;
    if (Dos->e_magic != IMAGE_DOS_SIGNATURE ||
        Dos->e_lfanew < (LONG)sizeof(IMAGE_DOS_HEADER) ||
        (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) > NtosMod->Size) {
        return;
    }
    auto* Nt = (PIMAGE_NT_HEADERS64)(HostBase + Dos->e_lfanew);
    if (Nt->Signature != IMAGE_NT_SIGNATURE || Nt->OptionalHeader.Magic != IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        return;
    }
    const auto& ImpDir = Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];
    if (!ImpDir.VirtualAddress || ImpDir.Size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        ImpDir.VirtualAddress >= NtosMod->Size ||
        sizeof(IMAGE_IMPORT_DESCRIPTOR) > NtosMod->Size - ImpDir.VirtualAddress) {
        return;
    }

    const size_t MaxDescs = (std::min<size_t>)(
        ImpDir.Size / sizeof(IMAGE_IMPORT_DESCRIPTOR),
        (size_t)((NtosMod->Size - ImpDir.VirtualAddress) / sizeof(IMAGE_IMPORT_DESCRIPTOR)));

    uint32_t ResolvedCount = 0;
    uint32_t StubCount = 0;
    uint64_t CiInitAddr = 0;
    uint32_t CiInitRva = 0;

    auto* Descs = (PIMAGE_IMPORT_DESCRIPTOR)(HostBase + ImpDir.VirtualAddress);
    for (size_t D = 0; D < MaxDescs; ++D) {
        const IMAGE_IMPORT_DESCRIPTOR& Desc = Descs[D];
        if (!Desc.Name) break;
        if (Desc.Name >= NtosMod->Size || !Desc.FirstThunk || Desc.FirstThunk >= NtosMod->Size) {
            continue;
        }
        const char* RawDllName = (const char*)(HostBase + Desc.Name);
        const size_t MaxDllLen = (size_t)(NtosMod->Size - Desc.Name);
        const size_t DllLen = strnlen(RawDllName, MaxDllLen);
        if (DllLen == 0 || DllLen == MaxDllLen) {
            continue;
        }
        const std::string DllNameStr(RawDllName, DllLen);
        const std::string DllLower = MapSystemDllAlias(ToLowerCopy(DllNameStr));

        uint32_t OrigRva = Desc.OriginalFirstThunk ? Desc.OriginalFirstThunk : Desc.FirstThunk;
        uint32_t ThunkRva = Desc.FirstThunk;

        const bool UseDirectHost = !Uc || !GuestPageTables::HasAnyCr3Overrides();
        while ((uint64_t)ThunkRva + sizeof(uint64_t) <= NtosMod->Size &&
               (uint64_t)OrigRva + sizeof(uint64_t) <= NtosMod->Size) {
            uint64_t CurVal = 0;
            if (!UseDirectHost) {
                if (uc_mem_read(Uc, NtosMod->UcBase + ThunkRva, &CurVal, sizeof(CurVal)) != UC_ERR_OK) {
                    CurVal = ReadLe<uint64_t>(HostBase + ThunkRva);
                }
            } else {
                CurVal = ReadLe<uint64_t>(HostBase + ThunkRva);
            }
            if (CurVal == 0) break;

            if (CurVal < 0xFFFF000000000000ULL) {
                const uint64_t OrigVal = ReadLe<uint64_t>(HostBase + OrigRva);
                std::string LookupName;
                if (OrigVal & IMAGE_ORDINAL_FLAG64) {
                    LookupName = "#" + std::to_string((unsigned)IMAGE_ORDINAL64(OrigVal));
                } else {
                    const uint64_t ByNameRva = OrigVal & 0x7FFFFFFFULL;
                    if (ByNameRva + 3 >= NtosMod->Size) {
                        break;
                    }
                    const auto* Ibn = (const IMAGE_IMPORT_BY_NAME*)(HostBase + ByNameRva);
                    const size_t MaxFnLen = (size_t)(NtosMod->Size - (ByNameRva + 2));
                    const size_t FnLen = strnlen(Ibn->Name, MaxFnLen);
                    if (FnLen == 0 || FnLen == MaxFnLen) {
                        break;
                    }
                    LookupName.assign(Ibn->Name, FnLen);
                }

                std::string ResolvedModLower = DllLower;
                std::string ResolvedFuncName = LookupName;
                uint64_t TargetUcAddr = 0;
                ResolveExportByNameOrOrdinal(DllNameStr, LookupName, ResolvedModLower, ResolvedFuncName, TargetUcAddr);
                if (ResolvedModLower.empty()) ResolvedModLower = DllLower;
                if (ResolvedFuncName.empty()) ResolvedFuncName = LookupName;

                uint64_t ResolvedAddr = TargetUcAddr;
                if (!ResolvedAddr) {
                    bool IsData = false;
                    PVOID FoundFunc = nullptr;
                    ResolvedAddr = LookupProviderNoSentinelLock(ResolvedModLower, ResolvedFuncName, IsData, FoundFunc);
                    if (!IsData && FoundFunc) {
                        ResolvedAddr = AllocateOrReuseSentinel(ResolvedFuncName.c_str(), FoundFunc, false);
                    }
                }
                if (!ResolvedAddr) {
                    const std::string StubKey = ResolvedModLower + "!" + ResolvedFuncName;
                    ResolvedAddr = AllocateOrReuseSentinel(StubKey.c_str(), (PVOID)Provider::unimplemented_stub, false);
                    StubCount++;
                }

                if (ResolvedAddr) {
                    WriteLe<uint64_t>(HostBase + ThunkRva, static_cast<uint64_t>(ResolvedAddr));
                    if (!UseDirectHost) {
                        uc_mem_write(Uc, NtosMod->UcBase + ThunkRva, &ResolvedAddr, sizeof(ResolvedAddr));
                    }
                    if (DllLower == "ci.dll" && ResolvedFuncName == "CiInitialize") {
                        CiInitAddr = ResolvedAddr;
                        CiInitRva = ThunkRva;
                    }
                    ResolvedCount++;
                }
            }

            ThunkRva += sizeof(uint64_t);
            OrigRva += sizeof(uint64_t);
        }
    }

    if (ResolvedCount > 0) {
        Logger::Log("{GRN}ResolveNtoskrnlIat: resolved %u .idata slots (%u sentinel stubs, CI.dll!CiInitialize at nt+0x%x -> 0x%llx){RESET}\n",
            ResolvedCount, StubCount, CiInitRva, CiInitAddr);
    }
}

void UnicornEmu::CleanupLoadedModules() {
    {
        std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
        SysModFuncCache.clear();
    ClearSysModMissCache();
    }
    MappedSysMods.clear();
    gLowerModCache.clear();
    gLowerModCacheCount = 0;
    NextSysModAddr = SYSMOD_BASE_UC;
    NextStubModAddr = SYSMOD_BASE_UC + 0x40000000ULL;
    PEFile::ClearLoadedModules();
}
