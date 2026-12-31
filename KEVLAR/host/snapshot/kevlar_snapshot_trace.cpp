#include "host/config/kevlar_snapshot.h"
#include "host/snapshot/kevlar_snapshot_internal.h"
#include "host/config/config.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include <Logger/Logger.h>
#include <atomic>
#include <cctype>
#include <cstring>
#include <sstream>
#include <vector>

namespace KevlarSnapshot {

namespace {

uint64_t ReadDriverRvaForTrace(uc_engine* Uc) {
    uint64_t Rip = 0;
    uc_reg_read(Uc, UC_X86_REG_RIP, &Rip);
    return (Rip >= DRIVER_BASE_UC && Rip < DRIVER_BASE_UC + 0x10000000ULL) ? (Rip - DRIVER_BASE_UC) : Rip;
}

} // namespace

namespace detail {

std::shared_ptr<CtxMemTraceState> g_ActiveReplayTrace;
DrvWriteWatchState g_DrvWriteWatch;
std::vector<uc_hook> g_ReplayHooks;
static std::mutex g_ReplayTraceMu;
static std::mutex g_ReplayHooksMu;

namespace {

std::shared_ptr<CtxMemTraceState> SnapshotActiveTrace() {
    std::lock_guard<std::mutex> Lk(g_ReplayTraceMu);
    return g_ActiveReplayTrace;
}

std::atomic<uint32_t> gDataCountFast{ 0 };
std::atomic<uint32_t> gUsrCountFast{ 0 };
std::atomic<uint32_t> gTextBbCountFast{ 0 };
std::atomic<uint32_t> gCtxCountFast{ 0 };
std::atomic<uint32_t> gCtxMaxFast{ 2000 };
std::atomic<uint32_t> gDrvWatchCountFast{ 0 };

void DataMemTraceCb(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void*) {
    if (gDataCountFast.load(std::memory_order_relaxed) >= 2000) return;
    auto St = SnapshotActiveTrace();
    const auto& Spans = KevlarGlobal::LayoutSpans;
    uint64_t DataLo = DRIVER_BASE_UC + Spans.DataStartRva;
    uint64_t DataHi = DRIVER_BASE_UC + ((Spans.DataEndRva > Spans.DataStartRva) ? Spans.DataEndRva : Spans.ImageEndRva);
    if (!St || Address < DataLo || Address >= DataHi) return;
    uint64_t Off = Address - DRIVER_BASE_UC;
    uint64_t RipRva = ReadDriverRvaForTrace(Uc);
    bool IsWrite = (Type == UC_MEM_WRITE);
    uint64_t Key = ((Off & 0xFFFFFFULL) << 33) | ((RipRva & 0xFFFFFFFFULL) << 1) | (IsWrite ? 1ULL : 0ULL);
    {
        std::lock_guard<std::mutex> Guard(St->Mutex);
        if (St->DataCount >= 2000 || !St->SeenDataKeys.insert(Key).second) return;
        St->DataCount++;
        gDataCountFast.store((uint32_t)St->DataCount, std::memory_order_relaxed);
    }
    uint64_t Val = (uint64_t)Value;
    if (!IsWrite && Size > 0 && Size <= 8) { Val = 0; uc_mem_read(Uc, Address, &Val, (size_t)Size); }
    Logger::Log("[DATA_MEM] %c drv+0x%llx sz=%d rip_rva=0x%llx val=0x%llx\n", IsWrite ? 'W' : 'R', Off, Size, RipRva, Val);
}

void UsrMemTraceCb(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void*) {
    if (gUsrCountFast.load(std::memory_order_relaxed) >= 2000) return;
    auto St = SnapshotActiveTrace();
    if (!St) return;
    uint64_t RipRva = ReadDriverRvaForTrace(Uc);
    bool IsWrite = (Type == UC_MEM_WRITE);
    uint64_t Off = Address - USERMODE_MAPPING_BASE;
    uint64_t Key = ((Off & 0xFFFFFULL) << 33) | ((RipRva & 0xFFFFFFFFULL) << 1) | (IsWrite ? 1ULL : 0ULL);
    {
        std::lock_guard<std::mutex> Guard(St->Mutex);
        if (St->UsrCount >= 2000 || !St->SeenUsrKeys.insert(Key).second) return;
        St->UsrCount++;
        gUsrCountFast.store((uint32_t)St->UsrCount, std::memory_order_relaxed);
    }
    uint64_t Val = (uint64_t)Value;
    if (!IsWrite && Size > 0 && Size <= 8) { Val = 0; uc_mem_read(Uc, Address, &Val, (size_t)Size); }
    Logger::Log("[USR_MEM] %c usr+0x%llx (va=0x%llx) sz=%d rip_rva=0x%llx val=0x%llx\n",
        IsWrite ? 'W' : 'R', Off, Address, Size, RipRva, Val);
}

void TextBbTraceCb(uc_engine*, uint64_t Address, uint32_t Size, void*) {
    if (gTextBbCountFast.load(std::memory_order_relaxed) >= 1000) return;
    auto St = SnapshotActiveTrace();
    const auto& Spans = KevlarGlobal::LayoutSpans;
    uint64_t TextLo = DRIVER_BASE_UC + (Spans.TextStartRva ? Spans.TextStartRva : 0x1000ULL);
    uint64_t TextHi = DRIVER_BASE_UC + ((Spans.TextEndRva > Spans.TextStartRva) ? Spans.TextEndRva : Spans.ImageEndRva);
    if (!St || Address < TextLo || Address >= TextHi) return;
    uint64_t Rva = Address - DRIVER_BASE_UC;
    {
        std::lock_guard<std::mutex> Guard(St->Mutex);
        if (St->TextBbCount >= 1000 || !St->SeenTextBbs.insert(Rva).second) return;
        St->TextBbCount++;
        gTextBbCountFast.store((uint32_t)St->TextBbCount, std::memory_order_relaxed);
    }
    Logger::Log("[TEXT_BB] drv+0x%llx sz=%u\n", Rva, Size);
}

void DrvWriteWatchCb(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void*) {
    if (Type != UC_MEM_WRITE || !g_DrvWriteWatch.Enabled || Address < DRIVER_BASE_UC) return;
    if (gDrvWatchCountFast.load(std::memory_order_relaxed) >= 512) return;
    uint64_t Rva = Address - DRIVER_BASE_UC;
    bool InMain = (Rva >= g_DrvWriteWatch.LoRva && Rva < g_DrvWriteWatch.HiRva);
    bool InList = (g_DrvWriteWatch.WatchList && Rva >= g_DrvWriteWatch.ListRva && Rva < g_DrvWriteWatch.ListRva + 0x10ULL);
    if (!InMain && !InList) return;
    uint64_t RipRva = ReadDriverRvaForTrace(Uc);
    uint64_t Key = ((Rva & 0xFFFFFFULL) << 40) ^ ((RipRva & 0xFFFFFFFFULL) << 8) ^ (uint64_t)Value;
    {
        std::lock_guard<std::mutex> Guard(g_DrvWriteWatch.Mutex);
        if (g_DrvWriteWatch.Count >= 512 || !g_DrvWriteWatch.Seen.insert(Key).second) return;
        g_DrvWriteWatch.Count++;
        gDrvWatchCountFast.store((uint32_t)g_DrvWriteWatch.Count, std::memory_order_relaxed);
    }
    Logger::Log("[DRV_W] drv+0x%llx sz=%d rip_rva=0x%llx val=0x%llx\n", Rva, Size, RipRva, (uint64_t)Value);
}

} // namespace

void SetActiveReplayTrace(std::shared_ptr<CtxMemTraceState> Trace) {
    if (Trace) {
        std::lock_guard<std::mutex> Guard(Trace->Mutex);
        gDataCountFast.store((uint32_t)Trace->DataCount, std::memory_order_relaxed);
        gUsrCountFast.store((uint32_t)Trace->UsrCount, std::memory_order_relaxed);
        gTextBbCountFast.store((uint32_t)Trace->TextBbCount, std::memory_order_relaxed);
        gCtxCountFast.store((uint32_t)Trace->Count, std::memory_order_relaxed);
        gCtxMaxFast.store((uint32_t)Trace->MaxLogs, std::memory_order_relaxed);
    } else {
        gDataCountFast.store(0, std::memory_order_relaxed);
        gUsrCountFast.store(0, std::memory_order_relaxed);
        gTextBbCountFast.store(0, std::memory_order_relaxed);
        gCtxCountFast.store(0, std::memory_order_relaxed);
    }
    std::lock_guard<std::mutex> Lk(g_ReplayTraceMu);
    g_ActiveReplayTrace = std::move(Trace);
}

void InstallReplayTraceHooks(void* UcEnginePtr) {
    auto* Uc = reinterpret_cast<uc_engine*>(UcEnginePtr);
    if (!Uc) return;
    const auto& Spans = KevlarGlobal::LayoutSpans;
    auto TrackHook = [&](uc_hook H) {
        std::lock_guard<std::mutex> Lk(g_ReplayHooksMu);
        g_ReplayHooks.push_back(H);
    };
    uc_hook Hh = 0;
    if (SnapshotActiveTrace()) {
        if (uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)DataMemTraceCb, nullptr,
            DRIVER_BASE_UC + Spans.DataStartRva, DRIVER_BASE_UC + Spans.DataEndRva - 1) == UC_ERR_OK) TrackHook(Hh);
        if (uc_hook_add(Uc, &Hh, UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, (void*)UsrMemTraceCb, nullptr,
            USERMODE_MAPPING_BASE, USERMODE_MAPPING_BASE + 0x1000000ULL - 1) == UC_ERR_OK) TrackHook(Hh);
        if (uc_hook_add(Uc, &Hh, UC_HOOK_BLOCK, (void*)TextBbTraceCb, nullptr,
            DRIVER_BASE_UC + Spans.TextStartRva, DRIVER_BASE_UC + Spans.TextEndRva - 1) == UC_ERR_OK) TrackHook(Hh);
    }
    if (g_DrvWriteWatch.Enabled && g_DrvWriteWatch.HiRva > g_DrvWriteWatch.LoRva) {
        if (uc_hook_add(Uc, &Hh, UC_HOOK_MEM_WRITE, (void*)DrvWriteWatchCb, nullptr,
            DRIVER_BASE_UC + g_DrvWriteWatch.LoRva, DRIVER_BASE_UC + g_DrvWriteWatch.HiRva) == UC_ERR_OK) TrackHook(Hh);
        if (g_DrvWriteWatch.WatchList && g_DrvWriteWatch.ListRva != 0) {
            if (uc_hook_add(Uc, &Hh, UC_HOOK_MEM_WRITE, (void*)DrvWriteWatchCb, nullptr,
                DRIVER_BASE_UC + g_DrvWriteWatch.ListRva, DRIVER_BASE_UC + g_DrvWriteWatch.ListRva + 0x10ULL) == UC_ERR_OK) TrackHook(Hh);
        }
    }
}

void RemoveReplayTraceHooks(void* UcEnginePtr) {
    auto* Uc = reinterpret_cast<uc_engine*>(UcEnginePtr);
    std::vector<uc_hook> ToDel;
    {
        std::lock_guard<std::mutex> Lk(g_ReplayHooksMu);
        ToDel.swap(g_ReplayHooks);
    }
    if (Uc) {
        for (uc_hook H : ToDel) {
            if (H) uc_hook_del(Uc, H);
        }
    }
}

void CtxMemTraceCb(uc_engine* Uc, uc_mem_type Type, uint64_t Address, int Size, int64_t Value, void* UserData) {
    (void)UserData;
    if (gCtxCountFast.load(std::memory_order_relaxed) >= gCtxMaxFast.load(std::memory_order_relaxed)) return;
    auto St = SnapshotActiveTrace();
    if (!St || Address < St->BaseUc) return;
    uint64_t Off = Address - St->BaseUc;
    if (Off >= St->Size) return;
    uint64_t RipRva = ReadDriverRvaForTrace(Uc);
    bool IsWrite = (Type == UC_MEM_WRITE);
    uint64_t Key = ((Off & 0xFFFFULL) << 40) | ((RipRva & 0xFFFFFFFFULL) << 1) | (IsWrite ? 1ULL : 0ULL);
    {
        std::lock_guard<std::mutex> Guard(St->Mutex);
        if (St->Count >= St->MaxLogs || !St->SeenKeys.insert(Key).second) return;
        St->Count++;
        gCtxCountFast.store((uint32_t)St->Count, std::memory_order_relaxed);
    }
    uint64_t Val = (uint64_t)Value;
    if (!IsWrite && Size > 0 && Size <= 8) { Val = 0; uc_mem_read(Uc, Address, &Val, (size_t)Size); }
    Logger::Log("[CTX_MEM] %c +0x%llx sz=%d rip_rva=0x%llx val=0x%llx\n", IsWrite ? 'W' : 'R', Off, Size, RipRva, Val);
}

} // namespace detail

void EnableDrvWriteWatch(uint64_t LoRva, uint64_t HiRva, uint64_t ListRva) {
    if (HiRva <= LoRva) {
        Logger::Log("{RED}[DRV_WATCH] invalid range drv+0x%llx..0x%llx (hi must exceed lo){RESET}\n", LoRva, HiRva);
        return;
    }
    {
        std::lock_guard<std::mutex> Guard(detail::g_DrvWriteWatch.Mutex);
        detail::g_DrvWriteWatch.Enabled = true;
        detail::g_DrvWriteWatch.LoRva = LoRva;
        detail::g_DrvWriteWatch.HiRva = HiRva;
        detail::g_DrvWriteWatch.WatchList = (ListRva != 0);
        detail::g_DrvWriteWatch.ListRva = ListRva;
        detail::g_DrvWriteWatch.Count = 0;
        detail::g_DrvWriteWatch.Seen.clear();
        detail::gDrvWatchCountFast.store(0, std::memory_order_relaxed);
    }
    if (UnicornEmu::PrimaryEngine != nullptr) {
        detail::InstallReplayTraceHooks(UnicornEmu::PrimaryEngine);
    }
    Logger::Log("{GRN}[DRV_WATCH] enabled drv+0x%llx..0x%llx (list=0x%llx){RESET}\n",
        LoRva, HiRva, ListRva);
}

} // namespace KevlarSnapshot
