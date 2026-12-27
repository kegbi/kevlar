#pragma once
#include "include/common.h"
#include <iosfwd>

NTSTATUS h_DbgPrintEx(
    ULONG ComponentId,
    ULONG Level,
    PCSTR Format,
    ...
);

NTSTATUS h_DbgPrint(
    PCSTR Format,
    ...
);

NTSTATUS h_vDbgPrintEx(
    ULONG ComponentId,
    ULONG Level,
    PCCH Format,
    va_list arglist
);

NTSTATUS h_vDbgPrintExWithPrefix(
    PCCH Prefix,
    ULONG ComponentId,
    ULONG Level,
    PCCH Format,
    va_list arglist
);

NTSTATUS h_DbgSetDebugPrintCallback(PVOID DebugPrintCallback, BOOLEAN Enable);
void ExportDebugPrintCallbacksSnapshot(std::ostream& Out);
void ImportDebugPrintCallbackSnapshot(uint64_t CbUc);
void ResetDebugPrintCallbacks();
