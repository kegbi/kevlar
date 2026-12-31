#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include <Logger/Logger.h>
#include <PEMapper/pefile.h>
#include <SymParser/symparser.hpp>
#include "host/providers/provider.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include "include/common.h"
#include <array>
#include <malloc.h>

namespace {
constexpr size_t kSentinelSlotCount = SENTINEL_RANGE_SIZE / 0x10ULL;
std::array<std::atomic<const StubEntry*>, kSentinelSlotCount> gSentinelSlots{};
}

void UnicornEmu::ClearSentinelSlots() {
    for (auto& Slot : gSentinelSlots) {
        Slot.store(nullptr, std::memory_order_relaxed);
    }
}

const StubEntry* UnicornEmu::LookupSentinelSlot(uint64_t Addr) {
    if (Addr < SENTINEL_BASE_UC || Addr >= SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE) {
        return nullptr;
    }
    const size_t Idx = static_cast<size_t>((Addr - SENTINEL_BASE_UC) >> 4);
    if (Idx >= kSentinelSlotCount) return nullptr;
    return gSentinelSlots[Idx].load(std::memory_order_acquire);
}

uint64_t UnicornEmu::AllocateSentinelLocked(const char* FuncName, PVOID HostFunc, bool IsPassthrough) {
    if (!FuncName) {
        return 0;
    }

    NextSentinelAddr = (NextSentinelAddr + 0xF) & ~0xFULL;

    if (NextSentinelAddr >= SENTINEL_BASE_UC + SENTINEL_RANGE_SIZE - 0x100) {
        Logger::Log("{RED}Sentinel range exhausted!{RESET}\n");
        return 0;
    }

    uint64_t Addr = NextSentinelAddr;

    StubEntry Entry;
    Entry.Name = std::string(FuncName);
    Entry.HostFunc = HostFunc;
    Entry.SentinelAddr = Addr;
    Entry.IsPassthrough = IsPassthrough;
    Entry.ReturnWidth = Provider::GetHookReturnWidth(HostFunc);
    Entry.IsChkstk = (_stricmp(FuncName, "__chkstk") == 0 || _stricmp(FuncName, "_chkstk") == 0);
    Entry.LogCallstack = (Entry.Name.find("RtlDeleteRegistryValue") != std::string::npos ||
                          Entry.Name.find("RtlWriteRegistryValue") != std::string::npos);
    Entry.IsUnimplStub = (HostFunc == (PVOID)Provider::unimplemented_stub);

    auto [InsIt, Inserted] = SentinelMap.insert_or_assign(Addr, std::move(Entry));
    (void)Inserted;
    const size_t Idx = static_cast<size_t>((Addr - SENTINEL_BASE_UC) >> 4);
    if (Idx < kSentinelSlotCount) {
        gSentinelSlots[Idx].store(&InsIt->second, std::memory_order_release);
    }
    SentinelByKey.try_emplace(SentinelReuseKey{ InsIt->second.Name, HostFunc, IsPassthrough }, Addr);
    NextSentinelAddr += 0x10;

    return Addr;
}

uint64_t UnicornEmu::AllocateSentinel(const char* FuncName, PVOID HostFunc, bool IsPassthrough) {
    std::unique_lock<std::shared_mutex> Guard(EngineLock);
    return AllocateSentinelLocked(FuncName, HostFunc, IsPassthrough);
}

void UnicornEmu::BuildSentinelIat(PEFile* Module, uint64_t TargetBaseUc) {
    auto UcBase = TargetBaseUc ? TargetBaseUc : DRIVER_BASE_UC;
    auto UcHostBase = (unsigned char*)UnicornMem::UcToHost(UcBase);
    if (!UcHostBase) {
        Logger::Log("{RED}BuildSentinelIat: UC image not host-backed{RESET}\n");
        return;
    }

    auto DosHeader = (PIMAGE_DOS_HEADER)UcHostBase;
    if (DosHeader->e_magic != IMAGE_DOS_SIGNATURE || DosHeader->e_lfanew <= 0)
        return;
    auto NtHeaders = (PIMAGE_NT_HEADERS)(UcHostBase + DosHeader->e_lfanew);
    if (NtHeaders->Signature != IMAGE_NT_SIGNATURE)
        return;
    const uint64_t ImgSize = (Module && Module->GetVirtualSize() > 0)
        ? Module->GetVirtualSize()
        : (uint64_t)NtHeaders->OptionalHeader.SizeOfImage;
    if (ImgSize == 0)
        return;
    const unsigned char* ImgEnd = UcHostBase + ImgSize;
    auto ImportDir = &NtHeaders->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_IMPORT];

    if (!ImportDir->VirtualAddress || ImportDir->Size < sizeof(IMAGE_IMPORT_DESCRIPTOR) ||
        ImportDir->VirtualAddress >= ImgSize)
        return;

    const size_t MaxDescsByDir = ImportDir->Size / sizeof(IMAGE_IMPORT_DESCRIPTOR);
    auto ImportDesc = (PIMAGE_IMPORT_DESCRIPTOR)(UcHostBase + ImportDir->VirtualAddress);
    auto Ntdll = LoadLibraryA("ntdll.dll");

    int CountProvider = 0;
    int CountPassthrough = 0;
    int CountNativeFallback = 0;
    int CountUnimplemented = 0;
    int CountTotal = 0;

    std::vector<std::string> NativeFallbackList;
    std::vector<std::string> UnimplList;

    for (size_t DescIdx = 0;
         DescIdx < MaxDescsByDir && (const unsigned char*)(ImportDesc + 1) <= ImgEnd && ImportDesc->Name;
         ++DescIdx, ++ImportDesc) {
        if (ImportDesc->Name >= ImgSize || ImportDesc->FirstThunk >= ImgSize)
            continue;
        const char* RawDllName = (const char*)(UcHostBase + ImportDesc->Name);
        const size_t MaxDllLen = (size_t)(ImgSize - ImportDesc->Name);
        const size_t DllNameLen = strnlen(RawDllName, MaxDllLen);
        if (DllNameLen == 0 || DllNameLen == MaxDllLen)
            continue;
        std::string DllNameStr(RawDllName, DllNameLen);
        std::string LowerDll = DllNameStr;
        for (char& C : LowerDll) C = (char)tolower((unsigned char)C);
        LowerDll = MapSystemDllAlias(LowerDll);

        const uint32_t OrigRva = ImportDesc->OriginalFirstThunk
            ? ImportDesc->OriginalFirstThunk
            : ImportDesc->FirstThunk;
        if (OrigRva >= ImgSize)
            continue;
        PIMAGE_THUNK_DATA OrigThunk = (PIMAGE_THUNK_DATA)(UcHostBase + OrigRva);
        uint64_t IatThunkRva = ImportDesc->FirstThunk;

        for (; (const unsigned char*)(OrigThunk + 1) <= ImgEnd &&
               IatThunkRva + sizeof(IMAGE_THUNK_DATA) <= ImgSize &&
               OrigThunk->u1.AddressOfData;
             OrigThunk++, IatThunkRva += sizeof(IMAGE_THUNK_DATA)) {
            std::string LookupName;

            if (IMAGE_SNAP_BY_ORDINAL(OrigThunk->u1.Ordinal)) {
                USHORT Ordinal = IMAGE_ORDINAL(OrigThunk->u1.Ordinal);
                LookupName = "#" + std::to_string((unsigned)Ordinal);
            } else {
                const uint64_t ByNameRva = (OrigThunk->u1.AddressOfData & 0x7FFFFFFFULL);
                if (ByNameRva + 3 >= ImgSize)
                    break;
                auto ImportByName = (PIMAGE_IMPORT_BY_NAME)(UcHostBase + ByNameRva);
                const size_t MaxFnLen = (size_t)(ImgSize - (ByNameRva + 2));
                const size_t FnLen = strnlen(ImportByName->Name, MaxFnLen);
                if (FnLen == 0 || FnLen == MaxFnLen)
                    break;
                LookupName.assign(ImportByName->Name, FnLen);
            }

            std::string ResolvedModLower = LowerDll;
            std::string FuncNameStr = LookupName;
            uint64_t TargetUcAddr = 0;
            {
                std::string FwdMod;
                std::string FwdName;
                if (ResolveExportByNameOrOrdinal(DllNameStr, LookupName, FwdMod, FwdName, TargetUcAddr)) {
                    if (!FwdMod.empty()) ResolvedModLower = FwdMod;
                    if (!FwdName.empty()) FuncNameStr = FwdName;
                }
            }
            if (FuncNameStr.empty() || (FuncNameStr[0] == '#' && IMAGE_SNAP_BY_ORDINAL(OrigThunk->u1.Ordinal))) {
                if (FuncNameStr.empty()) {
                    USHORT Ordinal = IMAGE_ORDINAL(OrigThunk->u1.Ordinal);
                    FuncNameStr = DllNameStr + "!Ordinal_" + std::to_string((unsigned)Ordinal);
                }
            }

            const char* FuncName = FuncNameStr.c_str();
            const std::string QualifiedKey = ResolvedModLower + "!" + FuncNameStr;
            uint64_t SentinelAddr = 0;
            CountTotal++;

            PVOID FoundData = nullptr;
            PVOID FoundFunc = nullptr;
            {
                std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                auto DItQ = Provider::data_providers.find(QualifiedKey);
                if (DItQ != Provider::data_providers.end()) {
                    FoundData = DItQ->second;
                } else {
                    auto DIt = Provider::data_providers.find(FuncNameStr);
                    if (DIt != Provider::data_providers.end()) {
                        FoundData = DIt->second;
                    } else {
                        auto FItQ = Provider::function_providers.find(QualifiedKey);
                        if (FItQ != Provider::function_providers.end()) {
                            FoundFunc = FItQ->second;
                        } else {
                            auto FIt = Provider::function_providers.find(FuncNameStr);
                            if (FIt != Provider::function_providers.end()) {
                                FoundFunc = FIt->second;
                            }
                        }
                    }
                }
            }
            if (FoundData) {
                SentinelAddr = (uint64_t)FoundData;
                CountProvider++;
            } else if (FoundFunc) {
                SentinelAddr = AllocateOrReuseSentinel(FuncName, FoundFunc, false);
                CountProvider++;
            } else {
                auto NtdllAddr = Provider::IsSafeNtdllPassthrough(FuncName)
                    ? (PVOID)GetProcAddress(Ntdll, FuncName)
                    : nullptr;
                if (NtdllAddr) {
                    SentinelAddr = AllocateOrReuseSentinel(FuncName, NtdllAddr, true);
                    CountPassthrough++;
                } else if (TargetUcAddr != 0) {
                    SentinelAddr = TargetUcAddr;
                    CountNativeFallback++;
                    NativeFallbackList.push_back(DllNameStr + "!" + FuncNameStr);
                } else {
                    const std::string StubKey = QualifiedKey;
                    SentinelAddr = AllocateOrReuseSentinel(StubKey.c_str(), (PVOID)Provider::unimplemented_stub, false);
                    CountUnimplemented++;
                    UnimplList.push_back(DllNameStr + "!" + FuncNameStr);
                }
            }

            if (SentinelAddr) {
                auto ThunkHostPtr = (uint64_t*)(UcHostBase + IatThunkRva);
                *ThunkHostPtr = SentinelAddr;
            }
        }
    }

    Logger::Log("{CYN}BuildSentinelIat: %d total imports, %d provider, %d passthrough, %d native_fallback, %d unimplemented{RESET}\n",
        CountTotal, CountProvider, CountPassthrough, CountNativeFallback, CountUnimplemented);

    if (!NativeFallbackList.empty()) {
        Logger::Log("{YEL}Native-fallback imports (no provider hook):{RESET}\n");
        for (auto& Name : NativeFallbackList) {
            Logger::Log("{YEL}  [NATIVE-FALLBACK] %s{RESET}\n", Name.c_str());
        }
    }

    if (!UnimplList.empty()) {
        Logger::Log("{YEL}Unimplemented imports:{RESET}\n");
        for (auto& Name : UnimplList) {
            Logger::Log("{YEL}  [STUB] %s{RESET}\n", Name.c_str());
        }
    }
}

static void RelocateImage(unsigned char* ImageBuf, uint64_t BufSize, uint64_t OldBase, uint64_t NewBase) {
    if (!ImageBuf || BufSize < sizeof(IMAGE_DOS_HEADER))
        return;
    auto Dos = (PIMAGE_DOS_HEADER)ImageBuf;
    if (Dos->e_lfanew <= 0 || (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS) > BufSize)
        return;
    auto Nt = (PIMAGE_NT_HEADERS)(ImageBuf + Dos->e_lfanew);
    auto RelocDir = &Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_BASERELOC];

    if (!RelocDir->VirtualAddress || !RelocDir->Size)
        return;
    if ((uint64_t)RelocDir->VirtualAddress + RelocDir->Size > BufSize)
        return;

    int64_t Delta = (int64_t)(NewBase - OldBase);
    if (Delta == 0)
        return;

    auto RelocBlock = (PIMAGE_BASE_RELOCATION)(ImageBuf + RelocDir->VirtualAddress);
    auto RelocEnd = (uint8_t*)RelocBlock + RelocDir->Size;

    int FixupCount = 0;

    while ((uint8_t*)RelocBlock + sizeof(IMAGE_BASE_RELOCATION) <= RelocEnd && RelocBlock->SizeOfBlock >= sizeof(IMAGE_BASE_RELOCATION)) {
        if ((uint8_t*)RelocBlock + RelocBlock->SizeOfBlock > RelocEnd)
            break;
        uint32_t PageRva = RelocBlock->VirtualAddress;
        uint32_t NumEntries = (RelocBlock->SizeOfBlock - sizeof(IMAGE_BASE_RELOCATION)) / sizeof(WORD);
        auto Entries = (WORD*)((uint8_t*)RelocBlock + sizeof(IMAGE_BASE_RELOCATION));

        for (uint32_t I = 0; I < NumEntries; I++) {
            uint16_t Type = Entries[I] >> 12;
            uint16_t Offset = Entries[I] & 0xFFF;
            uint64_t TargetRva = (uint64_t)PageRva + Offset;

            if (Type == IMAGE_REL_BASED_DIR64) {
                if (TargetRva + sizeof(uint64_t) <= BufSize) {
                    uint64_t* FixupAddr = (uint64_t*)(ImageBuf + TargetRva);
                    *FixupAddr += Delta;
                    FixupCount++;
                }
            } else if (Type == IMAGE_REL_BASED_HIGHLOW) {
                if (TargetRva + sizeof(uint32_t) <= BufSize) {
                    uint32_t* FixupAddr = (uint32_t*)(ImageBuf + TargetRva);
                    *FixupAddr += (uint32_t)Delta;
                    FixupCount++;
                }
            } else if (Type == IMAGE_REL_BASED_ABSOLUTE) {
            }
        }

        RelocBlock = (PIMAGE_BASE_RELOCATION)((uint8_t*)RelocBlock + RelocBlock->SizeOfBlock);
    }

    Nt->OptionalHeader.ImageBase = NewBase;

    Logger::Log("{BLU}RelocateImage: applied %d fixups (delta=0x%llx){RESET}\n", FixupCount, Delta);
}

uint64_t UnicornEmu::MapDriverImage(PEFile* Driver, uint64_t DesiredBase) {
    uint64_t VirtSize = Driver->GetVirtualSize();
    uint64_t AlignedSize = (VirtSize + 0xFFF) & ~0xFFFULL;

    void* DriverHostCopy = _aligned_malloc((size_t)AlignedSize, 0x1000);
    if (!DriverHostCopy) {
        Logger::Log("{RED}MapDriverImage alloc failed{RESET}\n");
        return 0;
    }
    memcpy(DriverHostCopy, (void*)Driver->GetMappedImageBase(), (size_t)VirtSize);
    if (AlignedSize > VirtSize) {
        memset((uint8_t*)DriverHostCopy + VirtSize, 0, (size_t)(AlignedSize - VirtSize));
    }

    uint64_t HostLoadBase = Driver->GetImageBase();
    if (!HostLoadBase && VirtSize >= sizeof(IMAGE_DOS_HEADER)) {
        const auto* Dos = (const IMAGE_DOS_HEADER*)DriverHostCopy;
        if (Dos->e_magic == IMAGE_DOS_SIGNATURE && Dos->e_lfanew >= (LONG)sizeof(IMAGE_DOS_HEADER) &&
            (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= AlignedSize) {
            HostLoadBase = ((const IMAGE_NT_HEADERS64*)((const uint8_t*)DriverHostCopy + Dos->e_lfanew))->OptionalHeader.ImageBase;
        }
    }
    RelocateImage((unsigned char*)DriverHostCopy, AlignedSize, HostLoadBase, DesiredBase);

    if (!MapRegionPtr(PrimaryEngine, DesiredBase, AlignedSize, UC_PROT_ALL, DriverHostCopy, "DriverImage"))
        return 0;

    UnicornMem::TrackExistingOwned(DesiredBase, DriverHostCopy, AlignedSize, "DriverImage");

    Logger::Log("{BLU}MapDriverImage: 0x%llx (size=0x%llx, EP RVA=0x%llx, relocated from 0x%llx){RESET}\n",
        DesiredBase, AlignedSize, Driver->GetEP(), HostLoadBase);
    return DesiredBase;
}

uint64_t UnicornEmu::MapSystemModule(PEFile* Module, const char* Name) {
    if (!Module || !Module->GetMappedImageBase() || Module->GetVirtualSize() == 0) {
        Logger::Log("{YEL}MapSystemModule '%s': invalid or unmapped PEFile{RESET}\n", Name);
        return 0;
    }
    uint64_t VirtSize = Module->GetVirtualSize();
    uint64_t AlignedSize = (VirtSize + 0xFFF) & ~0xFFFULL;

    void* ModHostCopy = _aligned_malloc((size_t)AlignedSize, 0x1000);
    if (!ModHostCopy) {
        Logger::Log("{RED}MapSystemModule '%s' alloc failed{RESET}\n", Name);
        return 0;
    }

    memcpy(ModHostCopy, (void*)Module->GetMappedImageBase(), (size_t)VirtSize);
    if (AlignedSize > VirtSize) {
        memset((uint8_t*)ModHostCopy + VirtSize, 0, (size_t)(AlignedSize - VirtSize));
    }

    uint64_t HostLoadBase = Module->GetImageBase();
    if (!HostLoadBase && VirtSize >= sizeof(IMAGE_DOS_HEADER)) {
        const auto* Dos = (const IMAGE_DOS_HEADER*)ModHostCopy;
        if (Dos->e_magic == IMAGE_DOS_SIGNATURE && Dos->e_lfanew >= (LONG)sizeof(IMAGE_DOS_HEADER) &&
            (uint64_t)Dos->e_lfanew + sizeof(IMAGE_NT_HEADERS64) <= AlignedSize) {
            HostLoadBase = ((const IMAGE_NT_HEADERS64*)((const uint8_t*)ModHostCopy + Dos->e_lfanew))->OptionalHeader.ImageBase;
        }
    }
    uint64_t UcBase = NextSysModAddr;
    NextSysModAddr += AlignedSize + 0x10000;
    NextSysModAddr = (NextSysModAddr + 0xFFFF) & ~0xFFFFULL;

    RelocateImage((unsigned char*)ModHostCopy, AlignedSize, HostLoadBase, UcBase);

    if (!MapRegionPtr(PrimaryEngine, UcBase, AlignedSize, UC_PROT_ALL, ModHostCopy, Name))
        return 0;

    UnicornMem::TrackExistingOwned(UcBase, ModHostCopy, AlignedSize, Name);

    uc_hook Hh;
    uc_hook_add(PrimaryEngine, &Hh, UC_HOOK_CODE, (void*)Hooks::OnSysModExec, nullptr,
        UcBase, UcBase + AlignedSize - 1);

    SysModInfo Info;
    Info.UcBase = UcBase;
    Info.Size = AlignedSize;
    Info.Name = std::string(Name);
    Info.Pe = Module;
    MappedSysMods.push_back(Info);

    Logger::Log("{BLU}MapSystemModule '%s': UC 0x%llx (size=0x%llx, relocated from 0x%llx){RESET}\n",
        Name, UcBase, AlignedSize, HostLoadBase);

    std::string NameLower(Name);
    for (auto& C : NameLower) C = tolower(C);
    if (NameLower.find("ntoskrnl") != std::string::npos) {
        struct { const char* Name; uint8_t Value; } KernelGlobals[] = {
            { "KdDebuggerEnabled",    0x00 },
            { "KdDebuggerNotPresent", 0x01 },
            { "KdEnteredDebugger",    0x00 },
        };
        for (auto& G : KernelGlobals) {
            uint64_t Rva = Module->GetExport(std::string(G.Name));
            if (Rva) {
                uint64_t UcAddr = UcBase + Rva;
                void* HostPtr = UnicornMem::UcToHost(UcAddr);
                if (HostPtr) {
                    *(uint8_t*)HostPtr = G.Value;
                    Logger::Log("{GRN}Patched ntoskrnl!%s (RVA 0x%llx) = 0x%02x{RESET}\n", G.Name, Rva, G.Value);
                }
            }
        }

        uint64_t Rva = Module->GetExport(std::string("KdPitchDebugger"));
        if (Rva) {
            uint64_t UcAddr = UcBase + Rva;
            void* HostPtr = UnicornMem::UcToHost(UcAddr);
            if (HostPtr) {
                *(uint8_t*)HostPtr = 0x01;
                Logger::Log("{GRN}Patched ntoskrnl!KdPitchDebugger (RVA 0x%llx) = 0x01{RESET}\n", Rva);
            }
        }

        uint64_t NtBuildRva = Module->GetExport(std::string("NtBuildNumber"));
        if (NtBuildRva) {
            uint64_t UcAddr = UcBase + NtBuildRva;
            void* HostPtr = UnicornMem::UcToHost(UcAddr);
            if (HostPtr) {
                uint32_t CurrentBuild = *(uint32_t*)HostPtr;
                Logger::Log("{GRN}ntoskrnl!NtBuildNumber (RVA 0x%llx) = 0x%x (build %u, free=%s){RESET}\n",
                    NtBuildRva, CurrentBuild, CurrentBuild & 0xFFFF,
                    (CurrentBuild & 0xF0000000) == 0xF0000000 ? "yes" : "no");
            }
        }

        const std::string ntosPath = GetHostSystem32FilePath("ntoskrnl.exe");
        auto initServiceDescriptorTable = [&](const char* tableSymName, bool warnIfMissing) {
            if (KevlarGlobal::OfflineMode) {
                return;
            }
            auto tableSym = symparser::find_symbol(ntosPath.c_str(), tableSymName);
            if (!tableSym || !tableSym->rva) {
                if (warnIfMissing) {
                    Logger::Log("{YEL}%s symbol not found in ntoskrnl PDB{RESET}\n", tableSymName);
                }
                return;
            }
            const uint64_t tableUcAddr = UcBase + tableSym->rva;
            auto* tableHost = (uint8_t*)UnicornMem::UcToHost(tableUcAddr);
            if (!tableHost) {
                return;
            }
            const uint64_t currentServiceTable = *(uint64_t*)tableHost;
            if (currentServiceTable != 0) {
                if (warnIfMissing) {
                    Logger::Log("{GRN}%s.ServiceTable already set: 0x%llx (relocation handled it){RESET}\n",
                        tableSymName, currentServiceTable);
                }
                return;
            }
            auto kiStSym = symparser::find_symbol(ntosPath.c_str(), "KiServiceTable");
            if (!kiStSym || !kiStSym->rva) {
                if (warnIfMissing) {
                    Logger::Log("{YEL}%s found but KiServiceTable symbol not in PDB — SSDT will be unavailable{RESET}\n", tableSymName);
                }
                return;
            }
            const uint64_t kiStUcAddr = UcBase + kiStSym->rva;
            *(uint64_t*)(tableHost + 0x00) = kiStUcAddr;

            uint32_t serviceLimit = 500;
            auto limitSym = symparser::find_symbol(ntosPath.c_str(), "KiServiceLimit");
            if (limitSym && limitSym->rva) {
                auto* limitHost = (uint32_t*)UnicornMem::UcToHost(UcBase + limitSym->rva);
                if (limitHost && *limitHost > 0 && *limitHost < 2000) {
                    serviceLimit = *limitHost;
                }
            }
            *(uint32_t*)(tableHost + 0x10) = serviceLimit;

            auto argSym = symparser::find_symbol(ntosPath.c_str(), "KiArgumentTable");
            if (argSym && argSym->rva) {
                *(uint64_t*)(tableHost + 0x18) = UcBase + argSym->rva;
            }

            Logger::Log("{GRN}Initialized %s at UC 0x%llx: ServiceTable=0x%llx (ntoskrnl+0x%llx) Limit=%u{RESET}\n",
                tableSymName, tableUcAddr, kiStUcAddr, (uint64_t)kiStSym->rva, serviceLimit);
        };

        initServiceDescriptorTable("KeServiceDescriptorTable", true);
        initServiceDescriptorTable("KeServiceDescriptorTableShadow", false);

        // Dynamically resolve IA32_LSTAR (ntoskrnl!KiSystemCall64Shadow / KiSystemCall64) without modifying .text
        uint64_t ResolvedLstarRva = 0;
        if (!KevlarGlobal::OfflineMode) {
            auto lstarSym = symparser::find_symbol(ntosPath.c_str(), "KiSystemCall64Shadow");
            if (!lstarSym || !lstarSym->rva)
                lstarSym = symparser::find_symbol(ntosPath.c_str(), "KiSystemCall64");
            if (lstarSym && lstarSym->rva && lstarSym->rva < AlignedSize)
                ResolvedLstarRva = lstarSym->rva;
        }
        if (!ResolvedLstarRva) {
            // Signature scan for `swapgs` (0F 01 F8) + `mov gs:[10h], rsp` (65 48 89 24 25 10 00 00 00)
            const uint8_t* NtosBytes = (const uint8_t*)ModHostCopy;
            auto Dos = (const IMAGE_DOS_HEADER*)NtosBytes;
            auto Nt = (const IMAGE_NT_HEADERS64*)(NtosBytes + Dos->e_lfanew);
            auto Sec = IMAGE_FIRST_SECTION(Nt);
            for (WORD S = 0; S < Nt->FileHeader.NumberOfSections && !ResolvedLstarRva; S++) {
                if ((Sec[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) continue;
                uint64_t SecStart = Sec[S].VirtualAddress;
                uint64_t SecEnd = SecStart + Sec[S].Misc.VirtualSize;
                if (SecEnd > AlignedSize) SecEnd = AlignedSize;
                for (uint64_t Off = SecStart; Off + 12 <= SecEnd; ) {
                    const uint8_t* Hit = (const uint8_t*)memchr(NtosBytes + Off, 0x0F, (size_t)(SecEnd - Off - 11));
                    if (!Hit) break;
                    Off = (uint64_t)(Hit - NtosBytes);
                    if (Hit[1] == 0x01 && Hit[2] == 0xF8 &&
                        Hit[3] == 0x65 && Hit[4] == 0x48 && Hit[5] == 0x89 &&
                        Hit[6] == 0x24 && Hit[7] == 0x25 && Hit[8] == 0x10 &&
                        Hit[9] == 0x00 && Hit[10] == 0x00 && Hit[11] == 0x00) {
                        ResolvedLstarRva = Off;
                        break;
                    }
                    ++Off;
                }
            }
        }
        uint64_t FinalLstarUc = UcBase + (ResolvedLstarRva ? ResolvedLstarRva : 0x411a00ULL);
        UnicornEmu::SetMsrValue(0xC0000082, FinalLstarUc);
        if (PrimaryEngine) {
            uc_x86_msr LstarMsr{ 0xC0000082, FinalLstarUc };
            uc_reg_write(PrimaryEngine, UC_X86_REG_MSR, &LstarMsr);
        }
        Logger::Log("{GRN}IA32_LSTAR -> UC 0x%llx (ntoskrnl+0x%llx){RESET}\n",
            FinalLstarUc, FinalLstarUc - UcBase);
    }

    return UcBase;
}
