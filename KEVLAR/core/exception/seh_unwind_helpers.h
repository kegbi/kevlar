#pragma once

#include "core/exception/seh_dispatch.h"
#include <cstdint>
#include <utility>
#include <vector>
#include <unicorn/unicorn.h>

namespace SehDetail {

enum class LanguageHandlerKind {
    Unknown,
    CSpecificHandler,
    GsHandlerCheck,
    GsHandlerCheckSeh,
};

bool FindModuleForAddress(uint64_t UcAddr, uint64_t& OutUcBase, uint64_t& OutSize, uint8_t** OutHostBase);
bool IsValidCodeAddress(uint64_t Addr);
bool ValidateUnwindInfoHeader(
    const uint8_t* HostBase, uint64_t ModSize, uint32_t UnwindRva,
    UNWIND_INFO_HEADER** OutInfo, uint8_t* OutVersion, uint8_t* OutFlags,
    uint32_t* OutAlignedCodes);
bool ValidateScopeTableData(
    const uint8_t* HostBase, uint64_t ModSize, uint32_t ScopeTableRva, bool RequireGsTrailer);
bool IsInProlog(uint32_t ControlPcRva, uint32_t BeginAddress, uint8_t SizeOfProlog);
LanguageHandlerKind ClassifyLanguageHandler(
    uc_engine* Uc, uint8_t* HostBase, uint64_t UcBase, uint64_t ModSize, uint32_t HandlerRva,
    uint32_t ScopeTableRva = 0);
void ClearHandlerClassifyCache();
bool IsInEpilogV2(
    const uint8_t* HostBase, uint64_t ModSize,
    const RUNTIME_FUNCTION_ENTRY* RtFunc, const UNWIND_INFO_HEADER* UnwindInfo,
    uint32_t ControlPcRva);
bool TryUnwindEpilogV2(
    uc_engine* Uc, const uint8_t* HostBase, uint64_t ModSize,
    const RUNTIME_FUNCTION_ENTRY* RtFunc, const UNWIND_INFO_HEADER* UnwindInfo,
    uint32_t ControlPcRva, uint64_t& InOutRsp, uint64_t InOutGprs[16],
    uint64_t* OutReturnAddr, uint64_t* OutCallerRsp);
bool ScanStackForReturnAddress(uc_engine* Uc, uint64_t StartRsp, uint64_t* OutAddr, uint64_t* OutNewRsp);
uint64_t SumUnwindStackAdjust(UNWIND_INFO_HEADER* UnwindInfo, UNWIND_CODE* Codes);
uint64_t CalculateEstablishedFrameAt(
    uc_engine* Uc, uint64_t Rsp, bool CanUseRegisterState,
    UNWIND_INFO_HEADER* UnwindInfo, UNWIND_CODE* Codes);
void ReadAllGprs(uc_engine* Uc, uint64_t Gprs[16]);
void WriteNonVolGprs(uc_engine* Uc, const uint64_t Gprs[16]);
bool UnwindFrameWithRegs(
    uc_engine* Uc, uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    uint64_t FrameRsp, uint64_t Gprs[16], uint64_t* OutReturnAddr, uint64_t* OutCallerRsp,
    uint32_t ControlPcRva = 0xFFFFFFFFu);
RUNTIME_FUNCTION_ENTRY* UnwindChainedPrefix(
    uc_engine* Uc, uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    uint32_t ControlPcRva, uint64_t& InOutRsp, uint64_t InOutGprs[16],
    UNWIND_INFO_HEADER** OutUnwindInfo, uint8_t* OutFlags,
    bool* OutMachFrameTerminated = nullptr, uint64_t* OutMachRip = nullptr, uint64_t* OutMachRsp = nullptr);
bool BuildExceptionContext(
    uc_engine* Uc, uint32_t ExceptionCode, uint64_t FaultRip,
    uint64_t FaultAddress, uint64_t AccessType, uint64_t& OutExPtrsAddr, uint64_t& OutNewRsp);
void RestoreNonVolatileRegs(uc_engine* Uc, uint64_t ContextUcAddr);
bool FindScopeWithFilter(
    uint8_t* HostImageBase, uint64_t UcImageBase, uint64_t ModSize, uint32_t ScopeTableRva,
    uint32_t FaultRva, uint32_t StartIndex,
    uint64_t& OutJumpTarget, uint32_t& OutFilterRva, uint32_t& OutMatchedIndex);
void CollectFinallyHandlersInScope(
    uint8_t* HostImageBase, uint64_t UcImageBase, uint64_t ModSize, uint32_t ScopeTableRva,
    uint32_t CheckRva, uint32_t MaxScopeIndex, uint32_t TargetJumpRva,
    uint64_t EstablishedFrame, std::vector<std::pair<uint64_t, uint64_t>>& OutFunclets);
RUNTIME_FUNCTION_ENTRY* ResolveChainedFunction(
    uint8_t* HostBase, uint64_t ModSize, RUNTIME_FUNCTION_ENTRY* RtFunc,
    UNWIND_INFO_HEADER** OutUnwindInfo, uint8_t* OutFlags);

} // namespace SehDetail
