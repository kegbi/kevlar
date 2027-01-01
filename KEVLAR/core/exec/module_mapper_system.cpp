#include "include/unaligned_io.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/exec/timing_spoof.h"
#include "core/exec/whp_dynload.h"
#include <Logger/Logger.h>
#include <PEMapper/pefile.h>
#include <SymParser/symparser.hpp>
#include "host/providers/ntoskrnl_provider.h"
#include "host/providers/provider.h"
#include "host/providers/static_export_provider.h"
#include "api/ex/ex_sync.h"
#include "api/mm/mm_pool.h"
#include "core/loader/environment.h"
#include "core/loader/os_layout.h"
#include "core/memory/guest_page_tables.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <malloc.h>

namespace {
uint64_t gEffectiveLockQueueBaseUc = KPCR_LOCK_QUEUE_UC;
} // namespace

uint64_t UnicornEmu::GetEffectiveLockQueueBaseUc() {
    return gEffectiveLockQueueBaseUc;
}

uint64_t UnicornEmu::MapStubModule(const char* Name, uint64_t ClaimedImageSize) {
    uint64_t EffectiveSpan = (ClaimedImageSize > 0x2000ULL)
        ? ((ClaimedImageSize + 0xFFFULL) & ~0xFFFULL)
        : 0x2000ULL;
    if (EffectiveSpan > 0x2000000ULL)
        EffectiveSpan = 0x2000000ULL;
    uint64_t StubSize = EffectiveSpan;

    void* HostBuf = VirtualAlloc(nullptr, (SIZE_T)StubSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!HostBuf) {
        Logger::Log("{RED}MapStubModule '%s' alloc failed{RESET}\n", Name);
        return 0;
    }

    uint64_t UcBase = NextStubModAddr;
    NextStubModAddr += EffectiveSpan + 0x10000ULL;
    NextStubModAddr = (NextStubModAddr + 0xFFFFULL) & ~0xFFFFULL;

    auto DosHeader = (PIMAGE_DOS_HEADER)HostBuf;
    DosHeader->e_magic = IMAGE_DOS_SIGNATURE;
    DosHeader->e_lfanew = 0x80;

    auto NtHeaders = (PIMAGE_NT_HEADERS)((uint8_t*)HostBuf + 0x80);
    NtHeaders->Signature = IMAGE_NT_SIGNATURE;
    NtHeaders->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    NtHeaders->FileHeader.NumberOfSections = 1;
    NtHeaders->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    NtHeaders->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE | IMAGE_FILE_LARGE_ADDRESS_AWARE;

    auto OptHeader = (PIMAGE_OPTIONAL_HEADER64)&NtHeaders->OptionalHeader;
    OptHeader->Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    OptHeader->ImageBase = UcBase;
    OptHeader->SectionAlignment = 0x1000;
    OptHeader->FileAlignment = 0x200;
    OptHeader->SizeOfImage = (ClaimedImageSize > 0) ? (DWORD)ClaimedImageSize : 0x10000;
    OptHeader->SizeOfHeaders = 0x1000;
    OptHeader->Subsystem = IMAGE_SUBSYSTEM_NATIVE;
    OptHeader->MajorOperatingSystemVersion = 10;
    OptHeader->MinorOperatingSystemVersion = 0;
    OptHeader->MajorSubsystemVersion = 10;
    OptHeader->MinorSubsystemVersion = 0;
    OptHeader->NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    OptHeader->SizeOfStackReserve = 0x40000;
    OptHeader->SizeOfStackCommit = 0x1000;
    OptHeader->SizeOfHeapReserve = 0x100000;
    OptHeader->SizeOfHeapCommit = 0x1000;

    auto SectionHeader = (PIMAGE_SECTION_HEADER)((uint8_t*)OptHeader + NtHeaders->FileHeader.SizeOfOptionalHeader);
    memcpy(SectionHeader->Name, ".text\0\0\0", 8);
    SectionHeader->Misc.VirtualSize = 0x1000;
    SectionHeader->VirtualAddress = 0x1000;
    SectionHeader->SizeOfRawData = 0x200;
    SectionHeader->PointerToRawData = 0x200;
    SectionHeader->Characteristics = IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ | IMAGE_SCN_CNT_CODE;

    memset((uint8_t*)HostBuf + 0x1000, 0xC3, 0x1000);

    uc_err Err = uc_mem_map_ptr(PrimaryEngine, UcBase, StubSize, UC_PROT_ALL, HostBuf);
    if (Err != UC_ERR_OK) {
        Logger::Log("{RED}MapStubModule '%s' uc_mem_map_ptr failed: %s{RESET}\n", Name, uc_strerror(Err));
        VirtualFree(HostBuf, 0, MEM_RELEASE);
        return 0;
    }

    std::string StubName = std::string(Name) + " (stub)";
    {
        std::unique_lock<std::shared_mutex> RLock(RegionsLock);
        MappedRegions.push_back({ UcBase, StubSize, HostBuf, StubName, UC_PROT_ALL });
        NotifyMappedRegionsMutated();
    }
    UnicornMem::TrackExistingOwnedVirtualAlloc(UcBase, HostBuf, StubSize, StubName.c_str());

    return UcBase;
}

uint64_t UnicornEmu::MapKernelStructs() {
    uint64_t KpcrSize = 0x10000;
    KpcrBlock = _aligned_malloc((size_t)KpcrSize, 0x1000);
    if (!KpcrBlock) {
        Logger::Log("{RED}Failed to allocate KPCR block{RESET}\n");
        return 1;
    }
    memset(KpcrBlock, 0, (size_t)KpcrSize);

    memcpy(KpcrBlock, &FakeKPCR, sizeof(_KPCR));

    size_t KprcbCopySize = sizeof(_KPRCB);
    if (KprcbCopySize > KpcrSize - 0x180)
        KprcbCopySize = (size_t)(KpcrSize - 0x180);
    memcpy((uint8_t*)KpcrBlock + 0x180, &FakeCPU, KprcbCopySize);

    MapRegionPtr(PrimaryEngine, KPCR_BASE_UC, KpcrSize, UC_PROT_ALL, KpcrBlock, "KPCR+KPRCB");

    uint64_t KpcrAddr = KPCR_BASE_UC;
    uc_mem_write(PrimaryEngine, KPCR_BASE_UC + 0x18, &KpcrAddr, 8);

    uint64_t KprcbAddr = KPCR_BASE_UC + 0x180;
    uc_mem_write(PrimaryEngine, KPCR_BASE_UC + 0x20, &KprcbAddr, 8);

    uint64_t IdtAddr = IDT_BASE_UC;
    uc_mem_write(PrimaryEngine, KPCR_BASE_UC + 0x38, &IdtAddr, 8);

    uint64_t EthreadAddr = ETHREAD_BASE_UC;
    uc_mem_write(PrimaryEngine, KPCR_BASE_UC + 0x188, &EthreadAddr, 8);

    // Map dedicated KPCR.LockArray (gs:[0x28]) and KPRCB.LockQueue backing pages.
    constexpr uint64_t kLockPageSize = 0x1000;
    void* LockArrayPage = _aligned_malloc((size_t)kLockPageSize, 0x1000);
    void* LockQueuePage = _aligned_malloc((size_t)kLockPageSize, 0x1000);
    if (!LockArrayPage || !LockQueuePage) {
        if (LockArrayPage) _aligned_free(LockArrayPage);
        if (LockQueuePage) _aligned_free(LockQueuePage);
        Logger::Log("{RED}Failed to allocate KPCR LockArray/LockQueue pages{RESET}\n");
        return 1;
    }
    memset(LockArrayPage, 0, (size_t)kLockPageSize);
    memset(LockQueuePage, 0, (size_t)kLockPageSize);
    struct GuestSpinLockQueue {
        uint64_t Next;
        uint64_t Lock;
    };
    const uint64_t LockQueueWordsBase = gEffectiveLockQueueBaseUc ? gEffectiveLockQueueBaseUc : KPCR_LOCK_QUEUE_UC;
    auto* LockSlots = (GuestSpinLockQueue*)LockArrayPage;
    for (uint64_t I = 0; I < kLockPageSize / sizeof(GuestSpinLockQueue); ++I) {
        LockSlots[I].Next = 0;
        LockSlots[I].Lock = LockQueueWordsBase + I * sizeof(uint64_t);
    }
    MapRegionPtr(PrimaryEngine, KPCR_LOCK_ARRAY_UC, kLockPageSize, UC_PROT_ALL, LockArrayPage, "KPCR.LockArray");
    MapRegionPtr(PrimaryEngine, KPCR_LOCK_QUEUE_UC, kLockPageSize, UC_PROT_ALL, LockQueuePage, "KPRCB.LockQueue");
    uint64_t LockArrayAddr = KPCR_LOCK_ARRAY_UC;
    uc_mem_write(PrimaryEngine, KPCR_BASE_UC + 0x28, &LockArrayAddr, 8);
    UnicornMem::TrackExistingOwned(KPCR_LOCK_ARRAY_UC, LockArrayPage, kLockPageSize, "KPCR.LockArray");
    UnicornMem::TrackExistingOwned(KPCR_LOCK_QUEUE_UC, LockQueuePage, kLockPageSize, "KPRCB.LockQueue");
    OsLayout::InitKprcbLockQueue(KpcrBlock, LockQueueWordsBase);

    uint64_t EthreadSize = 0x10000;
    EthreadBlock = _aligned_malloc((size_t)EthreadSize, 0x1000);
    if (!EthreadBlock) {
        Logger::Log("{RED}Failed to allocate ETHREAD block{RESET}\n");
        return 1;
    }
    memset(EthreadBlock, 0, (size_t)EthreadSize);
    memcpy(EthreadBlock, &FakeKernelThread, sizeof(_ETHREAD));

    MapRegionPtr(PrimaryEngine, ETHREAD_BASE_UC, EthreadSize, UC_PROT_ALL, EthreadBlock, "ETHREAD");

    uint64_t EprocessAddr = EPROCESS_BASE_UC;
    uc_mem_write(PrimaryEngine, ETHREAD_BASE_UC + 0x220, &EprocessAddr, 8);
    uc_mem_write(PrimaryEngine, ETHREAD_BASE_UC + 0xB8, &EprocessAddr, 8);

    uint64_t EprocessSize = 0x10000;
    EprocessBlock = _aligned_malloc((size_t)EprocessSize, 0x1000);
    if (!EprocessBlock) {
        Logger::Log("{RED}Failed to allocate EPROCESS block{RESET}\n");
        return 1;
    }
    memset(EprocessBlock, 0, (size_t)EprocessSize);
    memcpy(EprocessBlock, &FakeSystemProcess, sizeof(_EPROCESS));

    MapRegionPtr(PrimaryEngine, EPROCESS_BASE_UC, EprocessSize, UC_PROT_ALL, EprocessBlock, "EPROCESS");

    uint64_t DrvObjSize = 0x10000;
    DrvObjBlock = _aligned_malloc((size_t)DrvObjSize, 0x1000);
    if (!DrvObjBlock) {
        Logger::Log("{RED}Failed to allocate DriverObject block{RESET}\n");
        return 1;
    }
    memset(DrvObjBlock, 0, (size_t)DrvObjSize);
    memcpy(DrvObjBlock, &drvObj, sizeof(_DRIVER_OBJECT));

    if (drvObj.DriverName.Buffer && drvObj.DriverName.Length > 0) {
        size_t DrvNameOff = sizeof(_DRIVER_OBJECT);
        DrvNameOff = (DrvNameOff + 0xF) & ~0xFULL;
        if (DrvNameOff + drvObj.DriverName.MaximumLength < DrvObjSize) {
            memcpy((uint8_t*)DrvObjBlock + DrvNameOff, drvObj.DriverName.Buffer, drvObj.DriverName.MaximumLength);
            auto DrvObjHost = (_DRIVER_OBJECT*)DrvObjBlock;
            DrvObjHost->DriverName.Buffer = (WCHAR*)(DRIVER_OBJ_BASE_UC + DrvNameOff);
        }
    }

    MapRegionPtr(PrimaryEngine, DRIVER_OBJ_BASE_UC, DrvObjSize, UC_PROT_ALL, DrvObjBlock, "DriverObject");

    uint64_t RegPathSize = 0x10000;
    RegPathBlock = _aligned_malloc((size_t)RegPathSize, 0x1000);
    if (!RegPathBlock) {
        Logger::Log("{RED}Failed to allocate RegistryPath block{RESET}\n");
        return 1;
    }
    memset(RegPathBlock, 0, (size_t)RegPathSize);
    memcpy(RegPathBlock, &RegistryPath, sizeof(UNICODE_STRING));

    if (RegistryPath.Buffer && RegistryPath.Length > 0) {
        size_t BufOffset = sizeof(UNICODE_STRING) + 0x100;
        BufOffset = (BufOffset + 0xF) & ~0xFULL;

        if (BufOffset + RegistryPath.MaximumLength < RegPathSize) {
            memcpy((uint8_t*)RegPathBlock + BufOffset, RegistryPath.Buffer, RegistryPath.MaximumLength);
            auto RegPathHost = (UNICODE_STRING*)RegPathBlock;
            RegPathHost->Buffer = (WCHAR*)(REGISTRY_PATH_BASE_UC + BufOffset);
        }
    }

    MapRegionPtr(PrimaryEngine, REGISTRY_PATH_BASE_UC, RegPathSize, UC_PROT_ALL, RegPathBlock, "RegistryPath");

    UnicornMem::TrackExisting(KPCR_BASE_UC, KpcrBlock, KpcrSize, "KPCR+KPRCB");
    UnicornMem::TrackExisting(ETHREAD_BASE_UC, EthreadBlock, EthreadSize, "ETHREAD");
    UnicornMem::TrackExisting(EPROCESS_BASE_UC, EprocessBlock, EprocessSize, "EPROCESS");
    UnicornMem::TrackExisting(DRIVER_OBJ_BASE_UC, DrvObjBlock, DrvObjSize, "DriverObject");
    UnicornMem::TrackExisting(REGISTRY_PATH_BASE_UC, RegPathBlock, RegPathSize, "RegistryPath");

    Logger::Log("{GRN}MapKernelStructs: all kernel structures mapped{RESET}\n");
    return 0;
}

uint64_t UnicornEmu::MapKuserSharedData() {
    if (!KusdBlock) {
        KusdBlock = _aligned_malloc(0x1000, 0x1000);
        memset(KusdBlock, 0, 0x1000);

        auto Kusd = (uint8_t*)KusdBlock;
        const auto OsVer = KevlarTelemetry::GetEffectiveOsVersion();
        const DWORD ProcCount = KevlarGlobal::GetVirtualProcessorCount();
        const uint32_t PhysPages = GetSimulatedPhysicalPageCount();
        const uint32_t Cookie = (0x5A3C9E17u ^ (OsVer.Build * 0x9E3779B1u) ^ (OsVer.Major << 8) ^ OsVer.Minor) | 1u;

        // Hermetic KUSER_SHARED_DATA baseline (zero reads from host 0x7FFE0000)
        WriteLe<uint32_t>(Kusd + 0x004, static_cast<uint32_t>(0x0FA00000u)); // TickCountMultiplier (15.625 ms)
        static const wchar_t kNtSystemRoot[] = L"C:\\Windows";
        memcpy(Kusd + 0x030, kNtSystemRoot, sizeof(kNtSystemRoot)); // NtSystemRoot (WCHAR[260])

        WriteLe<uint32_t>(Kusd + 0x240, static_cast<uint32_t>(0u));        // TimeZoneId = TIME_ZONE_ID_UNKNOWN (UTC)
        WriteLe<uint32_t>(Kusd + 0x244, static_cast<uint32_t>(0x200000u)); // LargePageMinimum (2 MiB)
        WriteLe<uint32_t>(Kusd + 0x260, static_cast<uint32_t>(OsVer.Build));
        WriteLe<uint32_t>(Kusd + 0x264, static_cast<uint32_t>(OsVer.ProductType));
        WriteLe<uint8_t>(Kusd + 0x268, static_cast<uint8_t>(1u));        // ProductTypeIsValid
        WriteLe<uint16_t>(Kusd + 0x26A, static_cast<uint16_t>(9u));        // NativeProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64
        WriteLe<uint32_t>(Kusd + 0x26C, static_cast<uint32_t>(OsVer.Major));
        WriteLe<uint32_t>(Kusd + 0x270, static_cast<uint32_t>(OsVer.Minor));

        // Baseline x64 ProcessorFeatures matching KEVLAR's CPUID model (XCR0=0x3: no AVX/AVX2)
        static const uint8_t kBaselinePf[] = {
            2, 3, 6, 8, 9, 10, 12, 13, 14, 17, 20, 22, 23, 28, 36, 37, 38
        };
        for (uint8_t PfIdx : kBaselinePf) {
            Kusd[0x274 + PfIdx] = 1u;
        }
        const auto Prof = KevlarTelemetry::GetProfileSnapshot();
        if (Prof.Loaded) {
            if (auto L1 = Prof.CpuidLeaves.find(1u); L1 != Prof.CpuidLeaves.end()) {
                Kusd[0x274 + 13] = (L1->second[2] & (1u << 0)) ? 1u : 0u;  // SSE3
                Kusd[0x274 + 14] = (L1->second[2] & (1u << 13)) ? 1u : 0u; // CMPXCHG16B
                Kusd[0x274 + 36] = (L1->second[2] & (1u << 9)) ? 1u : 0u;  // SSSE3
                Kusd[0x274 + 37] = (L1->second[2] & (1u << 19)) ? 1u : 0u; // SSE4.1
                Kusd[0x274 + 38] = (L1->second[2] & (1u << 20)) ? 1u : 0u; // SSE4.2
                Kusd[0x274 + 17] = (L1->second[2] & (1u << 26)) ? 1u : 0u; // XSAVE
                Kusd[0x274 + 39] = (L1->second[2] & (1u << 28)) ? 1u : 0u; // AVX
                Kusd[0x274 + 28] = (L1->second[2] & (1u << 30)) ? 1u : 0u; // RDRAND
            }
            if (auto L7 = Prof.CpuidSubLeaves.find(0x07ULL << 32); L7 != Prof.CpuidSubLeaves.end()) {
                Kusd[0x274 + 22] = (L7->second[1] & (1u << 0)) ? 1u : 0u;  // RDWRFSGSBASE
                Kusd[0x274 + 40] = (L7->second[1] & (1u << 5)) ? 1u : 0u;  // AVX2
            }
        } else if (KevlarGlobal::UseWhpBackend) {
            WHV_PROCESSOR_XSAVE_FEATURES XsaveCaps{};
            XsaveCaps.AsUINT64 = WhpDynLoad::Probe().XsaveFeatures;
            if (XsaveCaps.AvxSupport) {
                Kusd[0x274 + 39] = 1u; // AVX (matches WHP XCR0=0x7 and CPUID(1).ECX[28])
                if (XsaveCaps.Avx2Support) {
                    Kusd[0x274 + 40] = 1u; // AVX2 (matches WHP CPUID(7,0).EBX[5])
                }
            }
        }

        WriteLe<uint32_t>(Kusd + 0x2C4, static_cast<uint32_t>(1u));        // BootId (always >= 1 on booted Windows)
        WriteLe<uint32_t>(Kusd + 0x2D0, static_cast<uint32_t>((uint32_t)OsVer.SuiteMask));
        WriteLe<uint8_t>(Kusd + 0x2D4, static_cast<uint8_t>(0u));        // KdDebuggerEnabled
        WriteLe<uint8_t>(Kusd + 0x2D5, static_cast<uint8_t>(0x02u));     // MitigationPolicies (NX AlwaysOn)
        WriteLe<uint32_t>(Kusd + 0x2E8, static_cast<uint32_t>(PhysPages)); // NumberOfPhysicalPages (matches myRam)
        WriteLe<uint8_t>(Kusd + 0x2EC, static_cast<uint8_t>(0u));        // SafeBootMode
        WriteLe<int64_t>(Kusd + 0x300, static_cast<int64_t>(GetVirtualQpcHz()));
        WriteLe<uint32_t>(Kusd + 0x330, static_cast<uint32_t>(Cookie));    // Deterministic Cookie
        WriteLe<uint64_t>(Kusd + 0x3B8, static_cast<uint64_t>(0ULL));      // QpcBias
        WriteLe<uint32_t>(Kusd + 0x3C0, static_cast<uint32_t>(ProcCount)); // ActiveProcessorCount
        WriteLe<uint16_t>(Kusd + 0x3C4, static_cast<uint16_t>(1u));        // ActiveGroupCount
        WriteLe<uint8_t>(Kusd + 0x3C6, static_cast<uint8_t>(0u));        // QpcBypassEnabled = 0

        int64_t InitIntTime = GetVirtualInterruptTime100Ns();
        int64_t InitSysTime = GetVirtualSystemTime100Ns();
        int64_t InitTickCount = InitIntTime / 156250LL;
        WriteKSystemTime((volatile uint8_t*)(Kusd + 0x08), InitIntTime);
        WriteKSystemTime((volatile uint8_t*)(Kusd + 0x14), InitSysTime);
        WriteKSystemTime((volatile uint8_t*)(Kusd + 0x20), GetVirtualTimeZoneBias100Ns());
        WriteKSystemTime((volatile uint8_t*)(Kusd + 0x320), InitTickCount);
        WriteLe<uint32_t>(Kusd + 0x00, static_cast<uint32_t>((uint32_t)(InitTickCount & 0xFFFFFFFFULL)));

        Logger::Log("{BLU}KUSD hermetic: OS=%u.%u.%u Product=%u Suite=0x%x ActiveProcessors=%u PhysPages=%u Cookie=0x%08x LargePageMin=0x%x{RESET}\n",
            OsVer.Major, OsVer.Minor, OsVer.Build, OsVer.ProductType, (unsigned)OsVer.SuiteMask,
            ProcCount, PhysPages, Cookie, 0x200000u);

        if (!KusdStopEvent) KusdStopEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
        else ResetEvent(KusdStopEvent);
        KusdThreadRunning.store(true, std::memory_order_release);
        KusdThread = CreateThread(nullptr, 0, KusdUpdaterThread, KusdBlock, 0, nullptr);
        if (KusdThread) SetThreadPriority(KusdThread, THREAD_PRIORITY_HIGHEST);
    }

    MapRegionPtr(PrimaryEngine, KUSD_USER_BASE_UC, 0x1000, UC_PROT_READ, KusdBlock, "KUSER_SHARED_DATA_USER");
    UnicornMem::TrackExisting(KUSD_USER_BASE_UC, KusdBlock, 0x1000, "KUSER_SHARED_DATA_USER");
    UnicornMem::SetPageProtection(PrimaryEngine, KUSD_USER_BASE_UC, 0x1000, UC_PROT_READ);

    MapRegionPtr(PrimaryEngine, KUSD_BASE_UC, 0x1000, UC_PROT_READ, KusdBlock, "KUSER_SHARED_DATA");
    UnicornMem::TrackExisting(KUSD_BASE_UC, KusdBlock, 0x1000, "KUSER_SHARED_DATA");
    UnicornMem::SetPageProtection(PrimaryEngine, KUSD_BASE_UC, 0x1000, UC_PROT_READ);

    if (!HyperspaceBlock) {
        HyperspaceBlock = _aligned_malloc((size_t)HYPERSPACE_SIZE_UC, 0x1000);
        if (!HyperspaceBlock) {
            Logger::Log("{RED}MapKuserSharedData: hyperspace allocation failed{RESET}\n");
            return KUSD_BASE_UC;
        }

        memset(HyperspaceBlock, 0, (size_t)HYPERSPACE_SIZE_UC);

        auto Hyper = (uint8_t*)HyperspaceBlock;
        WriteLe<uint64_t>(Hyper + 0x40528, static_cast<uint64_t>(EPROCESS_BASE_UC));
        WriteLe<uint64_t>(Hyper + 0x417d0, static_cast<uint64_t>(KPCR_BASE_UC));
        WriteLe<uint64_t>(Hyper + 0x43728, static_cast<uint64_t>(KUSD_BASE_UC));
    }

    MapRegionPtr(PrimaryEngine, HYPERSPACE_BASE_UC, HYPERSPACE_SIZE_UC, UC_PROT_ALL, HyperspaceBlock, "HYPERSPACE");
    UnicornMem::TrackExisting(HYPERSPACE_BASE_UC, HyperspaceBlock, HYPERSPACE_SIZE_UC, "HYPERSPACE");

    if (!HypervisorSharedPageBlock) {
        HypervisorSharedPageBlock = _aligned_malloc(0x1000, 0x1000);
        if (!HypervisorSharedPageBlock) {
            Logger::Log("{RED}MapHypervisorSharedPage: allocation failed{RESET}\n");
        } else {
            memset(HypervisorSharedPageBlock, 0, 0x1000);
            auto Page = (uint8_t*)HypervisorSharedPageBlock;
            WriteLe<uint32_t>(Page + 0x00, static_cast<uint32_t>(0));
            WriteLe<uint32_t>(Page + 0x04, static_cast<uint32_t>(0));
            uint64_t QpcFreq = (uint64_t)GetVirtualQpcHz();
            uint64_t QpcMultiplier = (QpcFreq > 0) ? ((10000000ULL << 32) / QpcFreq) : 0;
            WriteLe<uint64_t>(Page + 0x08, static_cast<uint64_t>(QpcMultiplier));
            WriteLe<uint64_t>(Page + 0x10, static_cast<uint64_t>(0));
            Logger::Log("{BLU}HypervisorSharedPage: TimeUpdateLock=0x%08x Reserved=0x%08x QpcMultiplier=0x%llx QpcBias=0x%llx{RESET}\n",
                ReadLe<uint32_t>(Page + 0x00), ReadLe<uint32_t>(Page + 0x04),
                ReadLe<uint64_t>(Page + 0x08), ReadLe<uint64_t>(Page + 0x10));
        }
    }

    if (HypervisorSharedPageBlock) {
        MapRegionPtr(PrimaryEngine, HYPERVISOR_SHARED_PAGE_BASE_UC, 0x1000, UC_PROT_READ, HypervisorSharedPageBlock, "HYPERVISOR_SHARED_PAGE");
        UnicornMem::TrackExisting(HYPERVISOR_SHARED_PAGE_BASE_UC, HypervisorSharedPageBlock, 0x1000, "HYPERVISOR_SHARED_PAGE");
    }

    Logger::Log("{BLU}MapKuserSharedData: KUSD=0x%llx HYPERSPACE=0x%llx HV_SHARED_PAGE=0x%llx{RESET}\n",
        KUSD_BASE_UC, HYPERSPACE_BASE_UC, HYPERVISOR_SHARED_PAGE_BASE_UC);
    return KUSD_BASE_UC;
}

uint64_t UnicornEmu::MapDataExports() {
    Logger::Log("{CYN}MapDataExports: using lazy mapping via OnMemReadUnmapped{RESET}\n");
    return 0;
}

static bool IsRvaInWritableSection(uint8_t* HostBase, uint32_t Rva) {
    auto Dos = (PIMAGE_DOS_HEADER)HostBase;
    auto Nt = (PIMAGE_NT_HEADERS)(HostBase + Dos->e_lfanew);
    auto Section = IMAGE_FIRST_SECTION(Nt);

    for (WORD I = 0; I < Nt->FileHeader.NumberOfSections; I++) {
        uint32_t SecStart = Section[I].VirtualAddress;
        uint32_t SecEnd = SecStart + max(Section[I].Misc.VirtualSize, Section[I].SizeOfRawData);
        if (Rva >= SecStart && Rva < SecEnd) {
            return (Section[I].Characteristics & IMAGE_SCN_MEM_WRITE) != 0;
        }
    }
    return false;
}

void UnicornEmu::PatchSystemModuleExports() {
    for (auto& Mod : MappedSysMods) {
        std::string NameLower = Mod.Name;
        for (auto& C : NameLower) C = tolower(C);

        bool IsNtoskrnl = NameLower.find("ntoskrnl") != std::string::npos;

        auto HostBase = (uint8_t*)UnicornMem::UcToHost(Mod.UcBase);
        if (!HostBase) continue;

        if (IsNtoskrnl) {
            InitImageLoadConfig(HostBase, Mod.UcBase, Mod.Size, true);
        }

        int PatchedInPlace = 0;
        int RedirectedToUc = 0;

        const auto& AllExports = Mod.Pe->GetAllExports();

        for (auto& [ExportRva, ExportName] : AllExports) {
            bool HasData = false;
            PVOID DataPtr = nullptr;
            size_t CopySize = sizeof(uint64_t);
            {
                std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                auto DIt = Provider::data_providers.find(ExportName);
                if (DIt != Provider::data_providers.end()) {
                    HasData = true;
                    DataPtr = DIt->second;
                    auto SIt = Provider::data_export_sizes.find(ExportName);
                    if (SIt != Provider::data_export_sizes.end()) CopySize = SIt->second;
                }
            }
            if (HasData) {
                if (ExportName == "PsLoadedModuleList") {
                    uint64_t SentinelUcAddr = Mod.UcBase + ExportRva;
                    auto SentinelHost = (LIST_ENTRY*)(HostBase + ExportRva);

                    uint64_t OldSentinelUc = (uint64_t)Environment::PsLoadedModuleList;
                    if (!OldSentinelUc) continue;

                    auto OldSentinelHost = (LIST_ENTRY*)UnicornMem::UcToHost(OldSentinelUc);
                    if (!OldSentinelHost) continue;

                    uint64_t FirstLinkUc = (uint64_t)OldSentinelHost->Flink;
                    uint64_t LastLinkUc = (uint64_t)OldSentinelHost->Blink;
                    if (!FirstLinkUc || !LastLinkUc || FirstLinkUc == OldSentinelUc || LastLinkUc == OldSentinelUc) {
                        SentinelHost->Flink = (LIST_ENTRY*)SentinelUcAddr;
                        SentinelHost->Blink = (LIST_ENTRY*)SentinelUcAddr;
                    } else {
                        auto FirstHost = (LIST_ENTRY*)UnicornMem::UcToHost(FirstLinkUc);
                        auto LastHost = (LIST_ENTRY*)UnicornMem::UcToHost(LastLinkUc);
                        if (!FirstHost || !LastHost) continue;

                        SentinelHost->Flink = (LIST_ENTRY*)FirstLinkUc;
                        SentinelHost->Blink = (LIST_ENTRY*)LastLinkUc;
                        FirstHost->Blink = (LIST_ENTRY*)SentinelUcAddr;
                        LastHost->Flink = (LIST_ENTRY*)SentinelUcAddr;
                    }

                    Environment::PsLoadedModuleList = (PKLDR_DATA_TABLE_ENTRY)SentinelUcAddr;
                    {
                        std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                        Provider::data_providers["PsLoadedModuleList"] = (PVOID)SentinelUcAddr;
                    }

                    Logger::Log("{CYN}PatchSystemModuleExports: PsLoadedModuleList sentinel at UC 0x%llx (Flink=0x%llx, Blink=0x%llx){RESET}\n",
                        SentinelUcAddr, (uint64_t)SentinelHost->Flink, (uint64_t)SentinelHost->Blink);
                    PatchedInPlace++;
                    continue;
                }

                uint64_t VarUcAddr = (uint64_t)DataPtr;
                void* VarHost = UnicornMem::UcToHost(VarUcAddr);

                if (!VarHost || ExportRva + CopySize > Mod.Size)
                    continue;

                uint64_t ValuePreview = 0;
                memcpy(&ValuePreview, VarHost, CopySize < sizeof(uint64_t) ? CopySize : sizeof(uint64_t));

                bool Writable = IsRvaInWritableSection(HostBase, ExportRva);

                if (Writable) {
                    memcpy(HostBase + ExportRva, VarHost, CopySize);
                    {
                        std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                        Provider::data_providers[ExportName] = (PVOID)(Mod.UcBase + ExportRva);
                    }
                    if (ExportName == "PsLoadedModuleResource") {
                        h_ExInitializeResourceLite((_ERESOURCE*)(Mod.UcBase + ExportRva));
                        PsLoadedModuleResource = Mod.UcBase + ExportRva;
                    } else if (ExportName == "HalDispatchTable") {
                        HalDispatchTable = Mod.UcBase + ExportRva;
                    } else if (ExportName == "HalPrivateDispatchTable") {
                        HalPrivateDispatchTable = Mod.UcBase + ExportRva;
                    }
                    PatchedInPlace++;

                    Logger::Log("{CYN}  Patched %s at RVA 0x%x (%zu bytes, value=0x%llx){RESET}\n",
                        ExportName.c_str(), ExportRva, CopySize, ValuePreview);
                } else {
                    uint64_t UcAddr = UnicornMem::AllocateVariable(
                        PrimaryEngine, CopySize < 0x10 ? 0x10 : CopySize, ExportName.c_str());
                    if (UcAddr) {
                        void* UcHost = UnicornMem::UcToHost(UcAddr);
                        if (UcHost)
                            memcpy(UcHost, VarHost, CopySize);
                        {
                            std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                            Provider::data_providers[ExportName] = (PVOID)UcAddr;
                        }
                        if (ExportName == "PsLoadedModuleResource") {
                            h_ExInitializeResourceLite((_ERESOURCE*)UcAddr);
                            PsLoadedModuleResource = UcAddr;
                        } else if (ExportName == "HalDispatchTable") {
                            HalDispatchTable = UcAddr;
                        } else if (ExportName == "HalPrivateDispatchTable") {
                            HalPrivateDispatchTable = UcAddr;
                        }
                        RedirectedToUc++;

                        Logger::Log("{YEL}  Redirected %s (RVA 0x%x, read-only section) to UC 0x%llx (%zu bytes, value=0x%llx){RESET}\n",
                            ExportName.c_str(), ExportRva, UcAddr, CopySize, ValuePreview);
                    }
                }
            }
        }

        Logger::Log("{CYN}PatchSystemModuleExports: %s — %d patched in-place, %d redirected to UC, %d exports total{RESET}\n",
            Mod.Name.c_str(), PatchedInPlace, RedirectedToUc, (int)AllExports.size());

        if (IsNtoskrnl) {
            auto Dos = (PIMAGE_DOS_HEADER)HostBase;
            auto Nt = (PIMAGE_NT_HEADERS)(HostBase + Dos->e_lfanew);
            auto ExDir = &Nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
            Logger::Log("{CYN}NTOS PE verify: e_lfanew=0x%x ImageBase=0x%llx ExportDir RVA=0x%x Size=0x%x SizeOfImage=0x%x{RESET}\n",
                Dos->e_lfanew, Nt->OptionalHeader.ImageBase, ExDir->VirtualAddress, ExDir->Size,
                Nt->OptionalHeader.SizeOfImage);

            auto ExportDir = (PIMAGE_EXPORT_DIRECTORY)(HostBase + ExDir->VirtualAddress);
            Logger::Log("{CYN}NTOS Export verify: NumFuncs=%u NumNames=%u AddressOfFunctions=0x%x AddressOfNames=0x%x{RESET}\n",
                ExportDir->NumberOfFunctions, ExportDir->NumberOfNames,
                ExportDir->AddressOfFunctions, ExportDir->AddressOfNames);

            auto Section = IMAGE_FIRST_SECTION(Nt);
            for (WORD I = 0; I < Nt->FileHeader.NumberOfSections; I++) {
                Logger::Log("{GRY}  Section[%d] %-8.8s VA=0x%06x VSize=0x%06x Chars=0x%08x %s{RESET}\n",
                    I, Section[I].Name, Section[I].VirtualAddress, Section[I].Misc.VirtualSize,
                    Section[I].Characteristics,
                    (Section[I].Characteristics & IMAGE_SCN_MEM_WRITE) ? "WRITABLE" : "read-only");
            }

            // Locate and initialize ntoskrnl!MmPteBase / MmPdeBase / MmPpeBase / MmPxeBase so both
            // PDB-guided symbol lookups and MiGetPteAddress / .data RIP-relative scans read live bases.
            {
                const std::string NtosPath = GetHostSystem32FilePath("ntoskrnl.exe");
                struct SecInterval { uint64_t Start; uint64_t End; };
                std::vector<SecInterval> NonExecSecs;
                NonExecSecs.reserve(Nt->FileHeader.NumberOfSections);
                for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; ++S) {
                    if ((Section[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0) {
                        uint64_t SStart = Section[S].VirtualAddress;
                        uint64_t SEnd = SStart + max(Section[S].Misc.VirtualSize, Section[S].SizeOfRawData);
                        NonExecSecs.push_back({ SStart, SEnd });
                    }
                }
                auto IsNonExecRva = [&](uint64_t Rva) -> bool {
                    if (Rva == 0 || (Rva & 7ULL) != 0 || Rva + 8ULL > Mod.Size)
                        return false;
                    for (const auto& I : NonExecSecs) {
                        if (Rva >= I.Start && Rva + 8ULL <= I.End)
                            return true;
                    }
                    return false;
                };
                auto PatchPagingBaseSlot = [&](const char* SymName, uint64_t Rva, uint64_t CanonVal) {
                    if (!IsNonExecRva(Rva))
                        return;
                    WriteLe<uint64_t>(HostBase + Rva, static_cast<uint64_t>(CanonVal));
                    std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                    Provider::data_providers[SymName] = (PVOID)(Mod.UcBase + Rva);
                    Logger::Log("{GRN}  Initialized ntoskrnl!%s at RVA 0x%llx (UC 0x%llx) = 0x%llx{RESET}\n",
                        SymName, (unsigned long long)Rva, (unsigned long long)(Mod.UcBase + Rva), (unsigned long long)CanonVal);
                };

                uint64_t PteBaseRva = 0;
                uint64_t PdeBaseRva = 0;
                if (!KevlarGlobal::OfflineMode) {
                    if (auto Sym = symparser::find_symbol(NtosPath.c_str(), "MmPteBase"); Sym && Sym->rva)
                        PteBaseRva = Sym->rva;
                    if (auto Sym = symparser::find_symbol(NtosPath.c_str(), "MmPdeBase"); Sym && Sym->rva)
                        PdeBaseRva = Sym->rva;
                    if (auto Sym = symparser::find_symbol(NtosPath.c_str(), "MmPpeBase"); Sym && Sym->rva)
                        PatchPagingBaseSlot("MmPpeBase", Sym->rva, GuestPageTables::kPpeBaseVa);
                    if (auto Sym = symparser::find_symbol(NtosPath.c_str(), "MmPxeBase"); Sym && Sym->rva)
                        PatchPagingBaseSlot("MmPxeBase", Sym->rva, GuestPageTables::kPxeBaseVa);
                }

                // Offline signature scan across executable sections:
                // 1) Win10 / Win11 21H2-23H2 MiGetPteAddress: 48 C1 E9 09 48 B8 F8 FF FF FF 7F 00 00 00 48 23 C8 <REX.W mov/add reg, [rip+disp32]>
                // 2) Win10 / Win11 21H2-23H2 MiGetPdeAddress: 48 C1 E9 12 81 E1 F8 FF FF 3F <REX.W mov/add reg, [rip+disp32]>
                // 3) Win11 24H2+: RIP-relative load targeting a non-exec 8-byte slot holding default 0xFFFFF68000000000 / 0xFFFFF6FB40000000
                static const uint8_t kMiGetPtePrefix[17] = {
                    0x48, 0xC1, 0xE9, 0x09,
                    0x48, 0xB8, 0xF8, 0xFF, 0xFF, 0xFF, 0x7F, 0x00, 0x00, 0x00,
                    0x48, 0x23, 0xC8
                };
                static const uint8_t kMiGetPdePrefix[10] = {
                    0x48, 0xC1, 0xE9, 0x12,
                    0x81, 0xE1, 0xF8, 0xFF, 0xFF, 0x3F
                };
                for (WORD S = 0; S < Nt->FileHeader.NumberOfSections && (!PteBaseRva || !PdeBaseRva); ++S) {
                    if ((Section[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
                        continue;
                    uint64_t SecStart = Section[S].VirtualAddress;
                    uint64_t SecEnd = SecStart + Section[S].Misc.VirtualSize;
                    if (SecEnd > Mod.Size) SecEnd = Mod.Size;
                    for (uint64_t Off = SecStart; Off + 24 <= SecEnd; ++Off) {
                        const uint8_t* P = HostBase + Off;
                        const uint8_t B0 = P[0];
                        if (B0 != 0x48 && B0 != 0x4C)
                            continue;
                        if (!PteBaseRva && B0 == 0x48 && memcmp(P, kMiGetPtePrefix, sizeof(kMiGetPtePrefix)) == 0) {
                            const uint8_t* R = P + sizeof(kMiGetPtePrefix);
                            if ((R[0] == 0x48 || R[0] == 0x4C) && (R[1] == 0x8B || R[1] == 0x03) && ((R[2] & 0xC7) == 0x05)) {
                                int64_t Cand = (int64_t)(Off + sizeof(kMiGetPtePrefix) + 7) + (int64_t)(ReadLe<int32_t>(R + 3));
                                if (Cand > 0 && IsNonExecRva((uint64_t)Cand))
                                    PteBaseRva = (uint64_t)Cand;
                            }
                        }
                        if (!PdeBaseRva && B0 == 0x48 && memcmp(P, kMiGetPdePrefix, sizeof(kMiGetPdePrefix)) == 0) {
                            const uint8_t* R = P + sizeof(kMiGetPdePrefix);
                            if ((R[0] == 0x48 || R[0] == 0x4C) && (R[1] == 0x8B || R[1] == 0x03) && ((R[2] & 0xC7) == 0x05)) {
                                int64_t Cand = (int64_t)(Off + sizeof(kMiGetPdePrefix) + 7) + (int64_t)(ReadLe<int32_t>(R + 3));
                                if (Cand > 0 && IsNonExecRva((uint64_t)Cand))
                                    PdeBaseRva = (uint64_t)Cand;
                            }
                        }
                        if ((!PteBaseRva || !PdeBaseRva) &&
                            (P[1] == 0x8B || P[1] == 0x03) && ((P[2] & 0xC7) == 0x05)) {
                            int64_t Cand = (int64_t)(Off + 7) + (int64_t)(ReadLe<int32_t>(P + 3));
                            if (Cand > 0 && IsNonExecRva((uint64_t)Cand)) {
                                uint64_t SlotVal = ReadLe<uint64_t>(HostBase + (uint64_t)Cand);
                                if (!PteBaseRva && SlotVal == GuestPageTables::kPteBaseVa)
                                    PteBaseRva = (uint64_t)Cand;
                                else if (!PdeBaseRva && SlotVal == GuestPageTables::kPdeBaseVa)
                                    PdeBaseRva = (uint64_t)Cand;
                            }
                        }
                    }
                }
                if (PteBaseRva)
                    PatchPagingBaseSlot("MmPteBase", PteBaseRva, GuestPageTables::kPteBaseVa);
                if (PdeBaseRva)
                    PatchPagingBaseSlot("MmPdeBase", PdeBaseRva, GuestPageTables::kPdeBaseVa);
            }

            uint64_t PsExRva = Mod.Pe ? Mod.Pe->GetExport(std::string("PsCreateSystemThreadEx")) : 0;
            if (PsExRva && PsExRva + 0x140 <= Mod.Size && PrimaryEngine) {
                for (size_t Off = 0; Off + 11 <= 0x140; Off++) {
                    const uint8_t* P = HostBase + PsExRva + Off;
                    if (P[0] == 0x48 && P[1] == 0x8B && P[2] == 0x05 &&
                        P[7] == 0x48 && P[8] == 0x8B && P[9] == 0x58 && P[10] == 0x78) {
                        int64_t PartGlobalSigned = (int64_t)PsExRva + (int64_t)Off + 7 + (int64_t)(ReadLe<int32_t>(P + 3));
                        if (PartGlobalSigned >= 0 && (uint64_t)PartGlobalSigned + 8 <= Mod.Size) {
                            uint64_t PartGlobalRva = (uint64_t)PartGlobalSigned;
                            uint64_t PartUc = UnicornMem::AllocateVariable(PrimaryEngine, 0x100, "PspSystemPartition");
                            void* PartHost = PartUc ? UnicornMem::UcToHost(PartUc) : nullptr;
                            if (PartUc && PartHost) {
                                memset(PartHost, 0, 0x100);
                                WriteLe<uint64_t>((uint8_t*)PartHost + 0x78, static_cast<uint64_t>(EPROCESS_BASE_UC));
                                WriteLe<uint64_t>(HostBase + PartGlobalRva, static_cast<uint64_t>(PartUc));
                                void* EprocHost = UnicornMem::UcToHost(EPROCESS_BASE_UC);
                                if (EprocHost) {
                                    WriteLe<uint32_t>((uint8_t*)EprocHost + 0x5FC, static_cast<uint32_t>(ReadLe<uint32_t>((uint8_t*)EprocHost + 0x5FC) | (0x1000u)));
                                }
                                Logger::Log("{CYN}  Patched PspSystemPartition at RVA 0x%llx -> UC 0x%llx (EPROCESS+0x5FC|=0x1000){RESET}\n",
                                    PartGlobalRva, PartUc);
                            }
                        }
                        break;
                    }
                }
            }
            // Anchor KPCR.LockArray / KPRCB.LockQueue lock pointers inside ntoskrnl.exe's writable
            // non-executable .data slack so RtlPcToFileHeader(KPCR.LockArray[i].Lock) resolves ntoskrnl.
            for (WORD S = 0; S < Nt->FileHeader.NumberOfSections; ++S) {
                if (memcmp(Section[S].Name, ".data\0\0\0", 8) != 0)
                    continue;
                if ((Section[S].Characteristics & IMAGE_SCN_MEM_WRITE) == 0 ||
                    (Section[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) != 0)
                    continue;
                const uint64_t RawEnd = (uint64_t)Section[S].VirtualAddress + (uint64_t)Section[S].Misc.VirtualSize;
                const uint64_t AlignedEnd = (RawEnd + 0xFFFULL) & ~0xFFFULL;
                const uint64_t AlignedSlotStart = (RawEnd + 0xFULL) & ~0xFULL;
                constexpr uint64_t kLockSlotBytes = 0x100ULL; // 32 * sizeof(uint64_t)
                if (AlignedEnd <= Mod.Size && AlignedSlotStart + kLockSlotBytes <= AlignedEnd) {
                    const uint64_t NewLockQueueUc = Mod.UcBase + AlignedSlotStart;
                    memset(HostBase + AlignedSlotStart, 0, (size_t)kLockSlotBytes);
                    gEffectiveLockQueueBaseUc = NewLockQueueUc;
                    if (auto* LockArrayHost = (uint64_t*)UnicornMem::UcToHost(KPCR_LOCK_ARRAY_UC)) {
                        for (uint64_t I = 0; I < 32ULL; ++I) {
                            LockArrayHost[I * 2 + 1] = NewLockQueueUc + I * sizeof(uint64_t);
                        }
                    }
                    if (KpcrBlock) {
                        OsLayout::InitKprcbLockQueue(KpcrBlock, NewLockQueueUc);
                    }
                    Logger::Log("{CYN}  Rebased KPCR.LockArray/KPRCB.LockQueue targets into ntoskrnl.exe .data slack (UC 0x%llx){RESET}\n",
                        (unsigned long long)NewLockQueueUc);
                }
                break;
            }
            // Locate and initialize ntoskrnl!MmUnloadedDrivers (MM_UNLOADED_DRIVER[50] = 0x7D0 bytes)
            // and MmLastUnloadedDriver via MiRememberUnloadedDriver's 'MmDT' pool allocation sequence.
            if (PrimaryEngine) {
                bool PatchedUnloaded = false;
                for (WORD S = 0; S < Nt->FileHeader.NumberOfSections && !PatchedUnloaded; ++S) {
                    if ((Section[S].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0)
                        continue;
                    const uint64_t SecVa = Section[S].VirtualAddress;
                    const uint64_t SecSize = max(Section[S].Misc.VirtualSize, Section[S].SizeOfRawData);
                    if (SecVa >= Mod.Size || SecSize < 0x40 || SecVa + SecSize > Mod.Size)
                        continue;
                    const uint8_t* Code = HostBase + SecVa;
                    for (uint64_t Off = 16; Off + 48 <= SecSize; ) {
                        // mov r8d, 'MmDT' (0x54446D4D)
                        const uint8_t* Hit = (const uint8_t*)memchr(Code + Off, 0x41, (size_t)(SecSize - Off - 47));
                        if (!Hit) break;
                        Off = (uint64_t)(Hit - Code);
                        if (Hit[1] != 0xB8 ||
                            Hit[2] != 0x4D || Hit[3] != 0x6D ||
                            Hit[4] != 0x44 || Hit[5] != 0x54) {
                            ++Off;
                            continue;
                        }
                        ++Off;
                        const uint64_t MatchOff = Off - 1;
                        // Preceded within 16 bytes by mov edx, 0x7D0
                        bool HasSize = false;
                        for (uint64_t Back = 5; Back <= 16 && Back <= MatchOff; ++Back) {
                            const uint8_t* P = Code + (MatchOff - Back);
                            if (P[0] == 0xBA && P[1] == 0xD0 && P[2] == 0x07 && P[3] == 0x00 && P[4] == 0x00) {
                                HasSize = true;
                                break;
                            }
                        }
                        if (!HasSize)
                            continue;
                        // Followed within 24 bytes by mov [rip+disp32], rax (48 89 05 <disp>)
                        for (uint64_t Fwd = 6; Fwd <= 24 && MatchOff + Fwd + 7 <= SecSize; ++Fwd) {
                            const uint8_t* M = Code + (MatchOff + Fwd);
                            if (M[0] != 0x48 || M[1] != 0x89 || M[2] != 0x05)
                                continue;
                            const int32_t Disp = ReadLe<int32_t>(M + 3);
                            const int64_t PtrRvaSigned = (int64_t)(SecVa + MatchOff + Fwd + 7) + (int64_t)Disp;
                            if (PtrRvaSigned <= 0 || (PtrRvaSigned & 7) != 0 || (uint64_t)PtrRvaSigned + 8 > Mod.Size)
                                continue;
                            const uint64_t PtrRva = (uint64_t)PtrRvaSigned;
                            if (!IsRvaInWritableSection(HostBase, (uint32_t)PtrRva))
                                continue;
                            uint64_t UnloadedUc = UnicornMem::AllocateVariable(PrimaryEngine, 0x7D0, "MmUnloadedDrivers");
                            void* UnloadedHost = UnloadedUc ? UnicornMem::UcToHost(UnloadedUc) : nullptr;
                            if (UnloadedUc && UnloadedHost) {
                                memset(UnloadedHost, 0, 0x7D0);
                                WriteLe<uint64_t>(HostBase + PtrRva, static_cast<uint64_t>(UnloadedUc));
                                uint64_t LastRva = 0;
                                const uint64_t MovEnd = MatchOff + Fwd + 7;
                                for (uint64_t K = 0; K + 9 <= 48 && MovEnd + K + 9 <= SecSize; ++K) {
                                    const uint8_t* C = Code + (MovEnd + K);
                                    if (C[0] == 0x8B && C[1] == 0x05 &&
                                        C[6] == 0x83 && C[7] == 0xF8 && C[8] == 0x32) {
                                        const int32_t LDisp = ReadLe<int32_t>(C + 2);
                                        const int64_t LRvaSigned = (int64_t)(SecVa + MovEnd + K + 6) + (int64_t)LDisp;
                                        if (LRvaSigned > 0 && (LRvaSigned & 3) == 0 &&
                                            (uint64_t)LRvaSigned + 4 <= Mod.Size &&
                                            IsRvaInWritableSection(HostBase, (uint32_t)LRvaSigned)) {
                                            LastRva = (uint64_t)LRvaSigned;
                                            WriteLe<uint32_t>(HostBase + LastRva, static_cast<uint32_t>(0u));
                                        }
                                        break;
                                    }
                                }
                                Logger::Log("{CYN}  Patched MmUnloadedDrivers at RVA 0x%llx -> UC 0x%llx (MmLastUnloadedDriver RVA=0x%llx){RESET}\n",
                                    (unsigned long long)PtrRva, (unsigned long long)UnloadedUc, (unsigned long long)LastRva);
                                PatchedUnloaded = true;
                            }
                            break;
                        }
                        if (PatchedUnloaded)
                            break;
                    }
                }
            }
        }
    }
    for (const auto& Mod : MappedSysMods) {
        if (_stricmp(Mod.Name.c_str(), "ntoskrnl.exe") != 0 || !Mod.Pe)
            continue;
        auto* HostBase = (uint8_t*)UnicornMem::UcToHost(Mod.UcBase);
        const uint64_t CaptureRva = Mod.Pe->GetExport(std::string("KeCapturePersistentThreadState"));
        if (!HostBase || !CaptureRva || CaptureRva >= Mod.Size)
            break;
        const uint64_t ScanEnd = (CaptureRva + 0x400ULL < Mod.Size) ? (CaptureRva + 0x400ULL) : Mod.Size;
        for (uint64_t Off = CaptureRva; Off + 11 <= ScanEnd; ++Off) {
            const uint8_t* P = HostBase + Off;
            // mov rax, [rip+disp32]; mov [rbx+0x18], rax (MmPfnDatabase)
            if (P[0] == 0x48 && P[1] == 0x8B && P[2] == 0x05 &&
                P[7] == 0x48 && P[8] == 0x89 && P[9] == 0x43 && P[10] == 0x18) {
                const int32_t Disp = ReadLe<int32_t>(P + 3);
                const int64_t TargetSigned = (int64_t)(Off + 7) + (int64_t)Disp;
                if (TargetSigned > 0 && (TargetSigned & 7) == 0 &&
                    (uint64_t)TargetSigned + 8 <= Mod.Size &&
                    IsRvaInWritableSection(HostBase, (uint32_t)TargetSigned)) {
                    const uint64_t PfnGlobalRva = (uint64_t)TargetSigned;
                    WriteLe<uint64_t>(HostBase + PfnGlobalRva, static_cast<uint64_t>(GuestPageTables::kPfnDatabaseBaseVa));
                    Logger::Log("{CYN}  Patched MmPfnDatabase at RVA 0x%llx -> UC 0x%llx{RESET}\n",
                        (unsigned long long)PfnGlobalRva, (unsigned long long)GuestPageTables::kPfnDatabaseBaseVa);
                    break;
                }
            }
        }
        break;
    }
    ResolveNtoskrnlIat(PrimaryEngine);
    for (const auto& Mod : MappedSysMods) {
        auto* HostBase = (const uint8_t*)UnicornMem::UcToHost(Mod.UcBase);
        if (HostBase && Mod.Size >= 0x1000ULL) {
            ApplyPeSectionProtections(PrimaryEngine, Mod.UcBase, Mod.Size, HostBase, false);
        }
    }
}

void UnicornEmu::BuildSysModFuncCache() {
    std::lock_guard<std::mutex> Guard(SysModFuncCacheLock);
    SysModFuncCache.clear();
    ClearSysModMissCache();
    size_t TotalExports = 0;
    for (auto& Mod : MappedSysMods) {
        if (Mod.Pe) TotalExports += Mod.Pe->GetAllExports().size();
    }
    SysModFuncCache.reserve(TotalExports);
    HMODULE NtdllMod = GetModuleHandleA("ntdll.dll");
    std::vector<std::pair<std::string, PVOID>> NewPassthroughs;
    {
        std::shared_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
        for (auto& Mod : MappedSysMods) {
            const auto& AllExports = Mod.Pe->GetAllExports();
            for (const auto& [Rva, Name] : AllExports) {
                SysModFuncEntry Entry;
                Entry.UcBase = Mod.UcBase;
                Entry.Size = Mod.Size;
                Entry.ModName = Mod.Name;
                Entry.FuncName = Name;
                Entry.HostFunc = nullptr;
                Entry.IsPassthrough = false;
                Entry.IsKnown = false;

                auto FpIt = Provider::function_providers.find(Name);
                if (FpIt != Provider::function_providers.end()) {
                    Entry.HostFunc = FpIt->second;
                    Entry.IsKnown = true;
                } else {
                    auto PtIt = Provider::passthrough_provider_cache.find(Name);
                    if (PtIt != Provider::passthrough_provider_cache.end()) {
                        Entry.HostFunc = PtIt->second;
                        Entry.IsPassthrough = true;
                        Entry.IsKnown = true;
                    } else if (Name == "NtQuerySystemInformation" || Name == "ZwQuerySystemInformation" ||
                               Name == "NtQueryInformationProcess" || Name == "IoWMIOpenBlock" ||
                               Name == "IoGetDeviceInterfaces" || Name == "ExGetFirmwareEnvironmentVariable") {
                        Logger::Log("{RED}BuildSysModFuncCache: critical function '%s' NOT in function_providers!{RESET}\n", Name.c_str());
                    }
                }
                if (!Entry.HostFunc && NtdllMod && Provider::IsSafeNtdllPassthrough(Name.c_str())) {
                    auto NtdllAddr = (PVOID)GetProcAddress(NtdllMod, Name.c_str());
                    if (NtdllAddr) {
                        Entry.HostFunc = NtdllAddr;
                        Entry.IsPassthrough = true;
                        Entry.IsKnown = true;
                        NewPassthroughs.emplace_back(Name, NtdllAddr);
                    }
                }
                SysModFuncCache[Mod.UcBase + Rva] = std::move(Entry);
            }
        }
    }
    if (!NewPassthroughs.empty()) {
        std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
        for (auto& [Name, Addr] : NewPassthroughs) {
            Provider::passthrough_provider_cache[std::move(Name)] = Addr;
        }
    }
    Logger::Log("{GRN}BuildSysModFuncCache: %llu functions cached across %zu modules{RESET}\n",
        (uint64_t)SysModFuncCache.size(), MappedSysMods.size());
}
