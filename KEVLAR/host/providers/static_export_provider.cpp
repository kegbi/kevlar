#include "include/unaligned_io.h"

#include "host/providers/static_export_provider.h"
#include "host/providers/ntoskrnl_provider.h"
#include "host/providers/provider.h"
#include "api/ex/ex_sync.h"
#include "core/loader/environment.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include <Logger/Logger.h>
#include <vector>

namespace ntoskrnl_export {
    void Initialize() { InitializeExport(); }

    void InitializeObjectType() {
        auto AllocObjType = [](const char* VarName) -> uint64_t {
            uint64_t UcAddr = UnicornMem::AllocateVariable(
                UnicornEmu::PrimaryEngine, sizeof(_OBJECT_TYPE) * 2, VarName);
            if (auto* Host = (_OBJECT_TYPE*)UnicornMem::UcToHost(UcAddr)) {
                Host->TotalNumberOfObjects = 1;
            }
            if (UcAddr && VarName) {
                UnicornEmu::RegisterKstructWatch(UnicornEmu::PrimaryEngine, UcAddr, sizeof(_OBJECT_TYPE), VarName);
            }
            return UcAddr;
        };

        PsProcessType = (_OBJECT_TYPE*)AllocObjType("NTOSKRNL.PsProcessType");
        PsThreadType = (_OBJECT_TYPE*)AllocObjType("NTOSKRNL.PsThreadType");
        IoFileObjectType = AllocObjType("NTOSKRNL.IoFileObjectType");
        IoDriverObjectType = AllocObjType("NTOSKRNL.IoDriverObjectType");
        IoDeviceObjectType = AllocObjType("NTOSKRNL.IoDeviceObjectType");
        IoAdapterObjectType = AllocObjType("NTOSKRNL.IoAdapterObjectType");
        IoCompletionObjectType = AllocObjType("NTOSKRNL.IoCompletionObjectType");
        ExEventObjectType = AllocObjType("NTOSKRNL.ExEventObjectType");
        ExSemaphoreObjectType = AllocObjType("NTOSKRNL.ExSemaphoreObjectType");
        ExTimerObjectType = AllocObjType("NTOSKRNL.ExTimerObjectType");
        ExMutantObjectType = AllocObjType("NTOSKRNL.ExMutantObjectType");
        ExCallbackObjectType = AllocObjType("NTOSKRNL.ExCallbackObjectType");
        ExDesktopObjectType = AllocObjType("NTOSKRNL.ExDesktopObjectType");
        ExWindowStationObjectType = AllocObjType("NTOSKRNL.ExWindowStationObjectType");
        SeTokenObjectType = AllocObjType("NTOSKRNL.SeTokenObjectType");
        PsJobType = AllocObjType("NTOSKRNL.PsJobType");
        CmKeyObjectType = AllocObjType("NTOSKRNL.CmKeyObjectType");
        MmSectionObjectType = AllocObjType("NTOSKRNL.MmSectionObjectType");
        LpcPortObjectType = AllocObjType("NTOSKRNL.LpcPortObjectType");
        TmTransactionManagerObjectType = AllocObjType("NTOSKRNL.TmTransactionManagerObjectType");
        TmResourceManagerObjectType = AllocObjType("NTOSKRNL.TmResourceManagerObjectType");
        TmEnlistmentObjectType = AllocObjType("NTOSKRNL.TmEnlistmentObjectType");
        TmTransactionObjectType = AllocObjType("NTOSKRNL.TmTransactionObjectType");
    }

    void InitializePsLoadedModuleList() {
    }

    void InitializeRuntimeValues() {
        const auto OsVer = KevlarTelemetry::GetEffectiveOsVersion();
        uint32_t BuildNumber = OsVer.Build;
        NtBuildNumber = (uint32_t)(0xF0000000UL | BuildNumber);

        MmSystemRangeStart = 0xFFFF800000000000ULL;
        MmUserProbeAddress = 0x7FFFFFFEFFFFULL;
        MmHighestUserAddress = 0x7FFFFFFEFFFFULL;
        MmPteBase = 0xFFFFF68000000000ULL;
        MmPdeBase = 0xFFFFF6FB40000000ULL;
        MmPpeBase = 0xFFFFF6FB7DA00000ULL;
        MmPxeBase = 0xFFFFF6FB7DBED000ULL;
        MmPxeSelfMap = 0xFFFFF6FB7DBEDF68ULL;

        KeNumberProcessors = (uint8_t)KevlarGlobal::GetVirtualProcessorCount();

        // Hermetic US-English virtual Windows codepages (never leak host GetACP/GetOEMCP such as 65001 or non-US locales).
        NlsAnsiCodePage = 1252;
        NlsOemCodePage = 437;
        NlsMbCodePageTag = 0;
        NlsMbOemCodePageTag = 0;

        Mm64BitPhysicalAddress = 1;
        MmBadPointer = 0xFFFFFFFF00000000ULL;
        PsInitialSystemProcess = (uint64_t)EPROCESS_BASE_UC;

        Logger::Log("{CYN}RuntimeValues: NtBuildNumber=0x%x (%u) Processors=%u ACP=%u OEM=%u{RESET}\n",
            NtBuildNumber, BuildNumber, (uint32_t)KeNumberProcessors, (uint32_t)NlsAnsiCodePage, (uint32_t)NlsOemCodePage);
        Logger::Log("{CYN}RuntimeValues: MmSystemRangeStart=0x%llx MmUserProbeAddress=0x%llx MmHighestUserAddress=0x%llx{RESET}\n",
            MmSystemRangeStart, MmUserProbeAddress, MmHighestUserAddress);
    }

    void InitializeSystemTime() {

    }

    static void InitializeSeExports() {
        constexpr size_t kSeExportsAllocSize = 0x2000;
        constexpr size_t kSeExportsTableEnd = 0x400;

        uint64_t SepExportsUc = UnicornMem::AllocateVariable(
            UnicornEmu::PrimaryEngine, kSeExportsAllocSize, "NTOSKRNL.SepExports");
        auto* Base = (uint8_t*)UnicornMem::UcToHost(SepExportsUc);
        if (!SepExportsUc || !Base) {
            Logger::Log("{RED}InitializeSeExports: allocation failed{RESET}\n");
            return;
        }
        memset(Base, 0, kSeExportsAllocSize);

        static constexpr uint64_t kPrivBlock0[] = {
            2, 3, 4, 5, 6, 7, 8, 9, 10, 15, 14, 11,
            12, 13, 16, 17, 18, 19, 20, 21, 22, 23, 24
        };
        for (size_t i = 0; i < sizeof(kPrivBlock0) / sizeof(kPrivBlock0[0]); ++i) {
            WriteLe<uint64_t>(Base + i * 8, static_cast<uint64_t>(kPrivBlock0[i]));
        }
        static constexpr uint64_t kPrivBlock1[] = { 0x19, 0x1a, 0x1b };
        for (size_t i = 0; i < sizeof(kPrivBlock1) / sizeof(kPrivBlock1[0]); ++i) {
            WriteLe<uint64_t>(Base + 0x168 + i * 8, static_cast<uint64_t>(kPrivBlock1[i]));
        }
        static constexpr uint64_t kPrivBlock2[] = { 0x1c, 0x1d, 0x1e, 0x1f, 0x20, 0x21, 0x22, 0x23 };
        for (size_t i = 0; i < sizeof(kPrivBlock2) / sizeof(kPrivBlock2[0]); ++i) {
            WriteLe<uint64_t>(Base + 0x190 + i * 8, static_cast<uint64_t>(kPrivBlock2[i]));
        }
        WriteLe<uint64_t>(Base + 0x228, static_cast<uint64_t>(0x24));

        size_t SidCursor = kSeExportsTableEnd;
        auto AllocSid = [&](uint8_t SubCount, uint8_t AuthLastByte, DWORD Sub0, DWORD Sub1) -> uint64_t {
            if (SidCursor + 0x20 > kSeExportsAllocSize) {
                Logger::Log("{RED}InitializeSeExports: SID arena exhausted at 0x%zx{RESET}\n", SidCursor);
                return 0;
            }
            uint8_t* S = Base + SidCursor;
            uint64_t UcSid = SepExportsUc + SidCursor;
            S[0] = 1; // Revision
            S[1] = SubCount;
            S[7] = AuthLastByte;
            WriteLe<DWORD>(S + 8, static_cast<DWORD>(Sub0));
            if (SubCount >= 2)
                WriteLe<DWORD>(S + 12, static_cast<DWORD>(Sub1));
            SidCursor += 0x20;
            return UcSid;
        };

        auto PopulateRange = [&](size_t StartOff, size_t EndOff, uint32_t BaseIdx) {
            uint32_t Idx = BaseIdx;
            for (size_t Off = StartOff; Off <= EndOff; Off += 8, Idx++) {
                uint64_t SidUc = 0;
                switch (Off) {
                case 0x0b8: SidUc = AllocSid(1, 0, 0, 0);          break; // SeNullSid (S-1-0-0)
                case 0x0c0: SidUc = AllocSid(1, 1, 0, 0);          break; // SeWorldSid (S-1-1-0)
                case 0x0c8: SidUc = AllocSid(1, 2, 0, 0);          break; // SeLocalSid (S-1-2-0)
                case 0x0d0: SidUc = AllocSid(1, 3, 0, 0);          break; // SeCreatorOwnerSid (S-1-3-0)
                case 0x0d8: SidUc = AllocSid(1, 3, 1, 0);          break; // SeCreatorGroupSid (S-1-3-1)
                case 0x0e0: SidUc = AllocSid(0, 5, 0, 0);          break; // SeNtAuthoritySid (S-1-5)
                case 0x0e8: SidUc = AllocSid(1, 5, 1, 0);          break; // SeDialupSid (S-1-5-1)
                case 0x0f0: SidUc = AllocSid(1, 5, 2, 0);          break; // SeNetworkSid (S-1-5-2)
                case 0x0f8: SidUc = AllocSid(1, 5, 3, 0);          break; // SeBatchSid (S-1-5-3)
                case 0x100: SidUc = AllocSid(1, 5, 4, 0);          break; // SeInteractiveSid (S-1-5-4)
                case 0x108: SidUc = AllocSid(1, 5, 18, 0);         break; // SeLocalSystemSid (S-1-5-18)
                case 0x110: SidUc = AllocSid(2, 5, 32, 544);       break; // SeAliasAdminsSid (S-1-5-32-544)
                case 0x118: SidUc = AllocSid(2, 5, 32, 545);       break; // SeAliasUsersSid (S-1-5-32-545)
                case 0x120: SidUc = AllocSid(2, 5, 32, 546);       break; // SeAliasGuestsSid (S-1-5-32-546)
                case 0x128: SidUc = AllocSid(2, 5, 32, 547);       break; // SeAliasPowerUsersSid (S-1-5-32-547)
                case 0x130: SidUc = AllocSid(2, 5, 32, 548);       break; // SeAliasAccountOpsSid (S-1-5-32-548)
                case 0x138: SidUc = AllocSid(2, 5, 32, 549);       break; // SeAliasSystemOpsSid (S-1-5-32-549)
                case 0x140: SidUc = AllocSid(2, 5, 32, 550);       break; // SeAliasPrintOpsSid (S-1-5-32-550)
                case 0x148: SidUc = AllocSid(2, 5, 32, 551);       break; // SeAliasBackupOpsSid (S-1-5-32-551)
                case 0x150: SidUc = AllocSid(1, 5, 11, 0);         break; // SeAuthenticatedUsersSid (S-1-5-11)
                case 0x158: SidUc = AllocSid(1, 5, 12, 0);         break; // SeRestrictedSid (S-1-5-12)
                case 0x160: SidUc = AllocSid(1, 5, 7, 0);          break; // SeAnonymousLogonSid (S-1-5-7)
                case 0x180: SidUc = AllocSid(1, 5, 19, 0);         break; // SeLocalServiceSid (S-1-5-19)
                case 0x188: SidUc = AllocSid(1, 5, 20, 0);         break; // SeNetworkServiceSid (S-1-5-20)
                case 0x1d8: SidUc = AllocSid(1, 16, 0x0000, 0);    break; // SeUntrustedMandatorySid
                case 0x1e0: SidUc = AllocSid(1, 16, 0x1000, 0);    break; // SeLowMandatorySid
                case 0x1e8: SidUc = AllocSid(1, 16, 0x2000, 0);    break; // SeMediumMandatorySid
                case 0x1f0: SidUc = AllocSid(1, 16, 0x3000, 0);    break; // SeHighMandatorySid
                case 0x1f8: SidUc = AllocSid(1, 16, 0x4000, 0);    break; // SeSystemMandatorySid
                default:    SidUc = AllocSid(1, 5, Idx, 0);        break;
                }
                WriteLe<uint64_t>(Base + Off, static_cast<uint64_t>(SidUc));
            }
        };

        PopulateRange(0x0b8, 0x160, 100);
        PopulateRange(0x180, 0x188, 200);
        PopulateRange(0x1d0, 0x220, 300);
        PopulateRange(0x230, 0x250, 400);
        // Note: Exact build-specific _SE_EXPORTS offsets beyond 0x250 vary across Windows 10/11 builds.
        // Populate 0x258..0x3F8 with valid PSIDs so drivers reading extended SID slots do not dereference NULL;
        // if a specific build has a non-PSID integer/LUID field in this range, override explicitly once confirmed from its PDB.
        PopulateRange(0x258, 0x3F8, 500);

        SeExportsPtr = SepExportsUc;
        Logger::Log("{CYN}InitializeSeExports: PSE_EXPORTS -> UC 0x%llx (SeDebugPrivilege=0x%llx, LocalSystemSid=0x%llx){RESET}\n",
            SeExportsPtr, ReadLe<uint64_t>(Base + 0x90), ReadLe<uint64_t>(Base + 0x108));
    }

    static uint64_t NTAPI h_HalDispatchStub(uint64_t A1, uint64_t A2, uint64_t A3, uint64_t A4) {
        (void)A1; (void)A2; (void)A3; (void)A4;
        return 0xC00000BBULL; // STATUS_NOT_SUPPORTED
    }

    static void InitializeKernelTableAndResourceExports() {
        _ERESOURCE EmptyResource{};
        Provider::AddDataImpl("PsLoadedModuleResource", &EmptyResource, sizeof(_ERESOURCE));
        if (Provider::data_providers.contains("PsLoadedModuleResource")) {
            auto* ResUc = (_ERESOURCE*)Provider::data_providers["PsLoadedModuleResource"];
            if (ResUc) {
                h_ExInitializeResourceLite(ResUc);
                PsLoadedModuleResource = (uint64_t)ResUc;
            }
        }

        uint64_t HalStubSentinel = UnicornEmu::AllocateSentinel("HalDispatchStub", (PVOID)h_HalDispatchStub);
        std::vector<uint64_t> HalDisp(30, HalStubSentinel);
        HalDisp[0] = 7ULL; // HAL_DISPATCH_VERSION
        Provider::AddDataImpl("HalDispatchTable", HalDisp.data(), HalDisp.size() * sizeof(uint64_t));
        if (Provider::data_providers.contains("HalDispatchTable")) {
            HalDispatchTable = (uint64_t)Provider::data_providers["HalDispatchTable"];
        }

        std::vector<uint64_t> HalPrivDisp(64, HalStubSentinel);
        HalPrivDisp[0] = 0x3DULL; // HAL_PRIVATE_DISPATCH_VERSION
        Provider::AddDataImpl("HalPrivateDispatchTable", HalPrivDisp.data(), HalPrivDisp.size() * sizeof(uint64_t));
        if (Provider::data_providers.contains("HalPrivateDispatchTable")) {
            HalPrivateDispatchTable = (uint64_t)Provider::data_providers["HalPrivateDispatchTable"];
        }

        uint64_t LegalAnsiUc = UnicornMem::AllocateVariable(
            UnicornEmu::PrimaryEngine, 256, "NTOSKRNL.FsRtlLegalAnsiCharacterArray");
        if (auto* LegalHost = LegalAnsiUc ? (uint8_t*)UnicornMem::UcToHost(LegalAnsiUc) : nullptr) {
            constexpr uint8_t kFatLegal  = 0x01u;
            constexpr uint8_t kHpfsLegal = 0x02u;
            constexpr uint8_t kNtfsLegal = 0x04u;
            constexpr uint8_t kWildChar  = 0x08u;
            constexpr uint8_t kOleLegal  = 0x10u;
            memset(LegalHost, 0, 256);
            for (int Ch = 0x20; Ch < 256; ++Ch) {
                uint8_t Flags = kFatLegal | kHpfsLegal | kNtfsLegal | kOleLegal;
                if (Ch == '"' || Ch == '*' || Ch == '<' || Ch == '>' || Ch == '?') {
                    Flags = kWildChar;
                } else if (Ch == '/' || Ch == ':' || Ch == '\\' || Ch == '|') {
                    Flags = 0u;
                } else if (Ch == '+' || Ch == ',' || Ch == ';' || Ch == '=' || Ch == '[' || Ch == ']') {
                    Flags = kHpfsLegal | kNtfsLegal | kOleLegal;
                } else if (Ch == 0x7F) {
                    Flags = kHpfsLegal | kNtfsLegal | kOleLegal;
                } else if (Ch >= 0x80) {
                    Flags = kFatLegal | kHpfsLegal | kNtfsLegal | kOleLegal;
                }
                LegalHost[Ch] = Flags;
            }
            FsRtlLegalAnsiCharacterArray = LegalAnsiUc;
        }
    }

    void InitializeExport() {
        InitializeRuntimeValues();
        ntoskrnl_export::InitializeObjectType();
        ntoskrnl_export::InitializePsLoadedModuleList();
        InitializeSeExports();
        InitializeKernelTableAndResourceExports();

        Provider::AddDataImpl("SeExports", &SeExportsPtr, sizeof(SeExportsPtr));
        Provider::AddDataImpl("KdDebuggerNotPresent", &KdDebuggerNotPresent, sizeof(KdDebuggerNotPresent));
        Provider::AddDataImpl("KiBugCheckData", KiBugCheckData, sizeof(KiBugCheckData));
        Provider::AddDataImpl("KdDebuggerEnabled", &KdDebuggerEnabled, sizeof(KdDebuggerEnabled));
        Provider::AddDataImpl("KdEnteredDebugger", &KdEnteredDebugger, sizeof(KdEnteredDebugger));
        Provider::AddDataImpl("PsInitialSystemProcess", &PsInitialSystemProcess, sizeof(PsInitialSystemProcess));
        {
            uint64_t SentUc = (uint64_t)Environment::PsLoadedModuleList;
            if (!SentUc) {
                SentUc = UnicornMem::AllocateVariable(
                    UnicornEmu::PrimaryEngine, sizeof(LIST_ENTRY), "PsLoadedModuleList.Head");
                if (auto* SentHost = SentUc ? (LIST_ENTRY*)UnicornMem::UcToHost(SentUc) : nullptr) {
                    SentHost->Flink = (LIST_ENTRY*)SentUc;
                    SentHost->Blink = (LIST_ENTRY*)SentUc;
                }
                Environment::PsLoadedModuleList = (PKLDR_DATA_TABLE_ENTRY)SentUc;
            }
            if (SentUc) {
                std::unique_lock<std::shared_mutex> PGuard(Provider::ProviderLock);
                Provider::data_providers["PsLoadedModuleList"] = (PVOID)SentUc;
                Provider::data_export_sizes["PsLoadedModuleList"] = sizeof(LIST_ENTRY);
                Provider::export_data_range.emplace_back((uintptr_t)SentUc, sizeof(LIST_ENTRY));
            }
        }
        Provider::AddDataImpl("PsProcessType", &PsProcessType, sizeof(PsProcessType));
        Provider::AddDataImpl("PsThreadType", &PsThreadType, sizeof(PsThreadType));
        Provider::AddDataImpl("InitSafeBootMode", &InitSafeBootMode, sizeof(InitSafeBootMode));
        Provider::AddDataImpl("MmSystemRangeStart", &MmSystemRangeStart, sizeof(MmSystemRangeStart));
        Provider::AddDataImpl("MmUserProbeAddress", &MmUserProbeAddress, sizeof(MmUserProbeAddress));
        Provider::AddDataImpl("MmHighestUserAddress", &MmHighestUserAddress, sizeof(MmHighestUserAddress));
        Provider::AddDataImpl("MmPteBase", &MmPteBase, sizeof(MmPteBase));
        Provider::AddDataImpl("MmPdeBase", &MmPdeBase, sizeof(MmPdeBase));
        Provider::AddDataImpl("MmPpeBase", &MmPpeBase, sizeof(MmPpeBase));
        Provider::AddDataImpl("MmPxeBase", &MmPxeBase, sizeof(MmPxeBase));
        Provider::AddDataImpl("MmPxeSelfMap", &MmPxeSelfMap, sizeof(MmPxeSelfMap));
        Provider::AddDataImpl("NtBuildNumber", &NtBuildNumber, sizeof(NtBuildNumber));
        Provider::AddDataImpl("KeNumberProcessors", &KeNumberProcessors, sizeof(KeNumberProcessors));
        Provider::AddDataImpl("NtGlobalFlag", &NtGlobalFlag, sizeof(NtGlobalFlag));
        Provider::AddDataImpl("IoDriverObjectType", &IoDriverObjectType, sizeof(IoDriverObjectType));
        Provider::AddDataImpl("IoDeviceObjectType", &IoDeviceObjectType, sizeof(IoDeviceObjectType));
        Provider::AddDataImpl("IoAdapterObjectType", &IoAdapterObjectType, sizeof(IoAdapterObjectType));
        Provider::AddDataImpl("IoFileObjectType", &IoFileObjectType, sizeof(IoFileObjectType));
        Provider::AddDataImpl("MmBadPointer", &MmBadPointer, sizeof(MmBadPointer));
        Provider::AddDataImpl("FsRtlLegalAnsiCharacterArray", &FsRtlLegalAnsiCharacterArray, sizeof(FsRtlLegalAnsiCharacterArray));
        Provider::AddDataImpl("IoCompletionObjectType", &IoCompletionObjectType, sizeof(IoCompletionObjectType));
        Provider::AddDataImpl("ExEventObjectType", &ExEventObjectType, sizeof(ExEventObjectType));
        Provider::AddDataImpl("ExSemaphoreObjectType", &ExSemaphoreObjectType, sizeof(ExSemaphoreObjectType));
        Provider::AddDataImpl("ExTimerObjectType", &ExTimerObjectType, sizeof(ExTimerObjectType));
        Provider::AddDataImpl("ExMutantObjectType", &ExMutantObjectType, sizeof(ExMutantObjectType));
        Provider::AddDataImpl("ExCallbackObjectType", &ExCallbackObjectType, sizeof(ExCallbackObjectType));
        Provider::AddDataImpl("ExDesktopObjectType", &ExDesktopObjectType, sizeof(ExDesktopObjectType));
        Provider::AddDataImpl("ExWindowStationObjectType", &ExWindowStationObjectType, sizeof(ExWindowStationObjectType));
        Provider::AddDataImpl("PsJobType", &PsJobType, sizeof(PsJobType));
        Provider::AddDataImpl("SeTokenObjectType", &SeTokenObjectType, sizeof(SeTokenObjectType));
        Provider::AddDataImpl("SeTokenType", &SeTokenObjectType, sizeof(SeTokenObjectType));
        Provider::AddDataImpl("CmKeyObjectType", &CmKeyObjectType, sizeof(CmKeyObjectType));
        Provider::AddDataImpl("MmSectionObjectType", &MmSectionObjectType, sizeof(MmSectionObjectType));
        Provider::AddDataImpl("LpcPortObjectType", &LpcPortObjectType, sizeof(LpcPortObjectType));
        Provider::AddDataImpl("TmTransactionManagerObjectType", &TmTransactionManagerObjectType, sizeof(TmTransactionManagerObjectType));
        Provider::AddDataImpl("TmResourceManagerObjectType", &TmResourceManagerObjectType, sizeof(TmResourceManagerObjectType));
        Provider::AddDataImpl("TmEnlistmentObjectType", &TmEnlistmentObjectType, sizeof(TmEnlistmentObjectType));
        Provider::AddDataImpl("TmTransactionObjectType", &TmTransactionObjectType, sizeof(TmTransactionObjectType));
        Provider::AddDataImpl("Mm64BitPhysicalAddress", &Mm64BitPhysicalAddress, sizeof(Mm64BitPhysicalAddress));
        Provider::AddDataImpl("NlsAnsiCodePage", &NlsAnsiCodePage, sizeof(NlsAnsiCodePage));
        Provider::AddDataImpl("NlsOemCodePage", &NlsOemCodePage, sizeof(NlsOemCodePage));
        Provider::AddDataImpl("NlsMbCodePageTag", &NlsMbCodePageTag, sizeof(NlsMbCodePageTag));
        Provider::AddDataImpl("NlsMbOemCodePageTag", &NlsMbOemCodePageTag, sizeof(NlsMbOemCodePageTag));
        Provider::AddDataImpl("__security_cookie", &__security_cookie_val, sizeof(__security_cookie_val));
    }
} // namespace ntoskrnl_export
