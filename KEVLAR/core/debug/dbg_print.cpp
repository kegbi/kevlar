#include "include/common.h"
#include "dbg_print.h"
#include "api/rtl/crt_string.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <ostream>
#include <vector>

namespace {
std::mutex gDbgPrintCbMu;
std::vector<uint64_t> gDbgPrintCallbacks;
thread_local bool gInDbgPrintCallback = false;

void InvokeDebugPrintCallbacks(const std::string& RawMsg, ULONG ComponentId, ULONG Level) {
    if (gInDbgPrintCallback)
        return;
    std::vector<uint64_t> Snap;
    {
        std::lock_guard<std::mutex> Guard(gDbgPrintCbMu);
        Snap = gDbgPrintCallbacks;
    }
    if (Snap.empty())
        return;

    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (!Uc) return;

    const USHORT MsgLen = (USHORT)((RawMsg.size() > 0xFFFEu) ? 0xFFFEu : RawMsg.size());
    const size_t TotalBytes = 0x10u + (size_t)MsgLen + 1u;
    uint64_t BufUc = UnicornMem::AllocatePoolWithTag(Uc, TotalBytes, 'cPbD');
    auto* Host = BufUc ? (uint8_t*)UnicornMem::UcToHost(BufUc) : nullptr;
    if (!BufUc || !Host) {
        if (BufUc) UnicornMem::FreePool(Uc, BufUc);
        return;
    }
    memset(Host, 0, TotalBytes);
    WriteLe<uint16_t>(Host + 0x00, static_cast<uint16_t>(MsgLen));
    WriteLe<uint16_t>(Host + 0x02, static_cast<uint16_t>((uint16_t)(MsgLen + 1u)));
    WriteLe<uint64_t>(Host + 0x08, static_cast<uint64_t>(BufUc + 0x10ULL));
    if (MsgLen > 0) {
        memcpy(Host + 0x10, RawMsg.data(), MsgLen);
    }

    struct ScopedGuard {
        ScopedGuard() { gInDbgPrintCallback = true; }
        ~ScopedGuard() { gInDbgPrintCallback = false; }
    } ReentGuard;

    uint8_t CurIrql = UnicornEmu::GetEngineIrql(Uc);
    for (uint64_t CbUc : Snap) {
        if (!CbUc) continue;
        UnicornEmu::InvokeGuestFunction(CbUc, BufUc, ComponentId, Level, 0, 3, nullptr, CurIrql);
    }
    UnicornMem::FreePool(Uc, BufUc);
}
} // namespace

template <size_t N>
static const char* ReadDbgFormatStr(PCSTR Format, char (&Scratch)[N]) {
    if (!Format) return nullptr;
    if (const char* HostFmt = (const char*)UnicornMem::UcToHost((uint64_t)Format))
        return HostFmt;
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    if (Uc && uc_mem_read(Uc, (uint64_t)Format, Scratch, sizeof(Scratch) - 1) == UC_ERR_OK) {
        Scratch[sizeof(Scratch) - 1] = '\0';
        return Scratch;
    }
    return nullptr;
}

static void TrimTrailingNewlines(std::string& S) {
    while (!S.empty() && (S.back() == '\n' || S.back() == '\r'))
        S.pop_back();
}

NTSTATUS h_DbgPrintEx(
    ULONG ComponentId,
    ULONG Level,
    PCSTR Format,
    ...
) {
    char Scratch[512] = {};
    const char* HostFmt = ReadDbgFormatStr(Format, Scratch);
    if (!HostFmt) {
        Logger::Log("{GRY}[DbgPrintEx] Component=%u Level=%u: (null/unreadable 0x%llx){RESET}\n",
            ComponentId, Level, (uint64_t)Format);
        return STATUS_SUCCESS;
    }

    uint64_t RawArgs[14] = {};
    va_list Ap;
    va_start(Ap, Format);
    for (int I = 0; I < 13; ++I)
        RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);

    std::string Out;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 13, Out);
    InvokeDebugPrintCallbacks(Out, ComponentId, Level);
    TrimTrailingNewlines(Out);
    Logger::Log("{GRY}[DbgPrintEx %u:%u] %s{RESET}\n", ComponentId, Level, Out.c_str());
    return STATUS_SUCCESS;
}

NTSTATUS h_DbgPrint(
    PCSTR Format,
    ...
) {
    char Scratch[512] = {};
    const char* HostFmt = ReadDbgFormatStr(Format, Scratch);
    if (!HostFmt) {
        Logger::Log("{GRY}[DbgPrint] (null/unreadable 0x%llx){RESET}\n", (uint64_t)Format);
        return STATUS_SUCCESS;
    }

    uint64_t RawArgs[16] = {};
    va_list Ap;
    va_start(Ap, Format);
    for (int I = 0; I < 15; ++I)
        RawArgs[I] = va_arg(Ap, uint64_t);
    va_end(Ap);

    std::string Out;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 15, Out);
    InvokeDebugPrintCallbacks(Out, 0xFFFFFFFFu /*DPFLTR_DEFAULT_ID / MAXULONG*/, 0u /*DPFLTR_INFO_LEVEL*/);
    TrimTrailingNewlines(Out);
    Logger::Log("{GRY}[DbgPrint] %s{RESET}\n", Out.c_str());
    return STATUS_SUCCESS;
}

NTSTATUS h_vDbgPrintEx(
    ULONG ComponentId,
    ULONG Level,
    PCCH Format,
    va_list arglist
) {
    return h_vDbgPrintExWithPrefix(nullptr, ComponentId, Level, Format, arglist);
}

NTSTATUS h_vDbgPrintExWithPrefix(
    PCCH Prefix,
    ULONG ComponentId,
    ULONG Level,
    PCCH Format,
    va_list arglist
) {
    char PrefixScratch[128] = {};
    char FmtScratch[512] = {};
    const char* HostPrefix = ReadDbgFormatStr(Prefix, PrefixScratch);
    const char* HostFmt = ReadDbgFormatStr(Format, FmtScratch);
    if (!HostFmt)
        return STATUS_SUCCESS;

    uint64_t RawArgs[24] = {};
    uint64_t UcArgPtr = (uint64_t)arglist;
    if (UcArgPtr) {
        for (int I = 0; I < 24; ++I) {
            if (auto* Slot = (const uint64_t*)UnicornMem::UcToHost(UcArgPtr + (uint64_t)I * 8ULL))
                RawArgs[I] = *Slot;
            else
                break;
        }
    }

    std::string Out;
    KevlarFormat::FormatNarrowFromUc(HostFmt, RawArgs, 24, Out);
    std::string Combined = (HostPrefix ? std::string(HostPrefix) : std::string()) + Out;
    InvokeDebugPrintCallbacks(Combined, ComponentId, Level);
    TrimTrailingNewlines(Out);
    Logger::Log("{GRY}[vDbgPrintEx %u:%u] %s%s{RESET}\n",
        ComponentId, Level, HostPrefix ? HostPrefix : "", Out.c_str());
    return STATUS_SUCCESS;
}

NTSTATUS h_DbgSetDebugPrintCallback(PVOID DebugPrintCallback, BOOLEAN Enable) {
    const uint64_t CbUc = (uint64_t)DebugPrintCallback;
    const uint64_t CallerRva = KevlarCurrentCallerRva();
    Logger::Log("{CYN}\tDbgSetDebugPrintCallback: callback=0x%llx enable=%d caller=drv+0x%llx{RESET}\n",
        CbUc, (int)Enable, CallerRva);
    if (!CbUc)
        return STATUS_INVALID_PARAMETER;

    std::lock_guard<std::mutex> Guard(gDbgPrintCbMu);
    auto It = std::find(gDbgPrintCallbacks.begin(), gDbgPrintCallbacks.end(), CbUc);
    if (Enable != FALSE) {
        if (It == gDbgPrintCallbacks.end()) {
            gDbgPrintCallbacks.push_back(CbUc);
            KevlarTelemetry::RecordCallback("DbgSetDebugPrintCallback", CbUc, CallerRva, "");
        }
        return STATUS_SUCCESS;
    }
    if (It == gDbgPrintCallbacks.end())
        return STATUS_INVALID_PARAMETER;
    gDbgPrintCallbacks.erase(It);
    return STATUS_SUCCESS;
}

void ExportDebugPrintCallbacksSnapshot(std::ostream& Out) {
    std::lock_guard<std::mutex> Guard(gDbgPrintCbMu);
    char Buf[128] = {};
    for (uint64_t CbUc : gDbgPrintCallbacks) {
        sprintf_s(Buf, "dbgprint\t0x%llx\t0x0\n", (unsigned long long)CbUc);
        Out << Buf;
    }
}

void ImportDebugPrintCallbackSnapshot(uint64_t CbUc) {
    if (!CbUc) return;
    std::lock_guard<std::mutex> Guard(gDbgPrintCbMu);
    if (std::find(gDbgPrintCallbacks.begin(), gDbgPrintCallbacks.end(), CbUc) == gDbgPrintCallbacks.end()) {
        gDbgPrintCallbacks.push_back(CbUc);
    }
}

void ResetDebugPrintCallbacks() {
    std::lock_guard<std::mutex> Guard(gDbgPrintCbMu);
    gDbgPrintCallbacks.clear();
}
