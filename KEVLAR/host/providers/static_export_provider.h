#pragma once

#include <unordered_map>

#include "include/ntoskrnl_struct.h"

#define MONITOR extern "C" inline

MONITOR uint32_t InitSafeBootMode = 0;
MONITOR unsigned char KdDebuggerNotPresent = true;

MONITOR uint64_t CcFastMdlReadWait = 0;
MONITOR uint64_t CmKeyObjectType = 0;
MONITOR uint64_t ExActivationObjectType = 0;
MONITOR uint64_t ExCompositionObjectType = 0;
MONITOR uint64_t ExCoreMessagingObjectType = 0;
MONITOR uint64_t ExCallbackObjectType = 0;
MONITOR uint64_t ExDesktopObjectType = 0;
MONITOR uint64_t ExEventObjectType = 0;
MONITOR uint64_t ExMutantObjectType = 0;
MONITOR uint64_t ExRawInputManagerObjectType = 0;
MONITOR uint64_t ExSemaphoreObjectType = 0;
MONITOR uint64_t ExTimerObjectType = 0;
MONITOR uint64_t ExWindowStationObjectType = 0;
MONITOR uint64_t FsRtlLegalAnsiCharacterArray = 0;
MONITOR uint64_t HalDispatchTable = 0;
MONITOR uint64_t HalPrivateDispatchTable = 0;
MONITOR uint64_t IoAdapterObjectType = 0;
MONITOR uint64_t IoCompletionObjectType = 0;
MONITOR uint64_t IoDeviceHandlerObjectSize = 0;
MONITOR uint64_t IoDeviceHandlerObjectType = 0;
MONITOR uint64_t IoDeviceObjectType = 0;
MONITOR uint64_t IoDriverObjectType = 0;
MONITOR uint64_t IoFileObjectType = 0;
MONITOR uint64_t IoReadOperationCount = 0;
MONITOR uint64_t IoReadTransferCount = 0;
MONITOR uint64_t IoStatisticsLock = 0;
MONITOR uint64_t IoWriteOperationCount = 0;
MONITOR uint64_t IoWriteTransferCount = 0;
MONITOR uint64_t KdComPortInUse = 0;
MONITOR uint8_t KdDebuggerEnabled = 0;
MONITOR uint8_t KdEnteredDebugger = 0;
MONITOR uint64_t KdEventLoggingEnabled = 0;
MONITOR uint64_t KdHvComPortInUse = 0;
MONITOR uint64_t KeDynamicPartitioningSupported = 0;
MONITOR uint64_t KeLastBranchMSR = 0;
MONITOR uint64_t KeLoaderBlock = 0;
MONITOR uint8_t KeNumberProcessors = 0;
MONITOR uint64_t KiBugCheckData[5] = {};
MONITOR uint64_t LpcPortObjectType = 0;
MONITOR uint32_t Mm64BitPhysicalAddress = 0;
MONITOR uint64_t MmBadPointer = 0;
MONITOR uint64_t MmHighestUserAddress = 0;
MONITOR uint64_t MmPdeBase = 0xFFFFF6FB40000000ULL;
MONITOR uint64_t MmPpeBase = 0xFFFFF6FB7DA00000ULL;
MONITOR uint64_t MmPteBase = 0xFFFFF68000000000ULL;
MONITOR uint64_t MmPxeBase = 0xFFFFF6FB7DBED000ULL;
MONITOR uint64_t MmPxeSelfMap = 0xFFFFF6FB7DBEDF68ULL;
MONITOR uint64_t MmSectionObjectType = 0;
MONITOR uint64_t MmSystemRangeStart = 0;
MONITOR uint64_t MmUserProbeAddress = 0;
MONITOR uint16_t NlsAnsiCodePage = 0;
MONITOR uint8_t NlsMbCodePageTag = 0;
MONITOR uint8_t NlsMbOemCodePageTag = 0;
MONITOR uint16_t NlsOemCodePage = 0;
MONITOR uint64_t NtBuildGUID = 0;
MONITOR uint64_t NtBuildLab = 0;
MONITOR uint32_t NtBuildNumber = 0;
MONITOR uint32_t NtGlobalFlag = 0;
MONITOR uint64_t POGOBuffer = 0;
MONITOR uint64_t PsInitialSystemProcess = 0;
MONITOR uint64_t PsJobType = 0;
MONITOR PKLDR_DATA_TABLE_ENTRY PsLoadedModuleList = 0;
MONITOR uint64_t PsLoadedModuleResource = 0x600000;
MONITOR uint64_t PsPartitionType = 0;
MONITOR _OBJECT_TYPE* PsProcessType = 0x0;
MONITOR uint64_t PsSiloContextNonPagedType = 0;
MONITOR uint64_t PsSiloContextPagedType = 0;
MONITOR _OBJECT_TYPE* PsThreadType = 0x0;
MONITOR uint64_t PsUILanguageComitted = 0;
MONITOR uint64_t SeILSigningPolicyPtr = 0;
MONITOR uint64_t SeExportsPtr = 0;
MONITOR uint64_t SePublicDefaultDacl = 0;
MONITOR uint64_t SeSystemDefaultDacl = 0;
MONITOR uint64_t SeSystemDefaultSd = 0;
MONITOR uint64_t SeTokenObjectType = 0;
MONITOR uint64_t TmEnlistmentObjectType = 0;
MONITOR uint64_t TmResourceManagerObjectType = 0;
MONITOR uint64_t TmTransactionManagerObjectType = 0;
MONITOR uint64_t TmTransactionObjectType = 0;
MONITOR uint64_t psMUITest = 0;
MONITOR uint64_t __security_cookie_val = 0x00002B992DDFA232ULL;

namespace ntoskrnl_export {
    void Initialize();
    void InitializeObjectType();
    void InitializePsLoadedModuleList();
    void InitializeRuntimeValues();
    void InitializeExport();
} // namespace ntoskrnl_export
