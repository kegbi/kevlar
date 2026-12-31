#include "include/unaligned_io.h"
#include "host/providers/ntoskrnl_provider.h"
#include "host/providers/static_export_provider.h"
#include "host/providers/provider.h"
#include "host/config/config.h"
#include "host/config/kevlar_telemetry.h"
#include "core/loader/os_layout.h"
#include "core/memory/guest_page_tables.h"

#include "api/ps/ps_process.h"
#include "api/ps/ps_silo_prefix.h"
#include "api/ob/ob_directory.h"
#include "api/ob/ob_object.h"
#include "api/ke/ke_event.h"
#include "api/ke/ke_timer.h"
#include "api/ke/ke_sync.h"
#include "api/ke/ke_misc.h"
#include "api/ex/ex_pool.h"
#include "api/ex/ex_sync.h"
#include "api/ex/ex_pushlock.h"
#include "api/ex/ex_rundown_queue.h"
#include "api/ex/ex_runonce_lists.h"
#include "api/ex/ex_misc.h"
#include "api/mm/mm_pool.h"
#include "api/mm/mm_mdl.h"
#include "api/mm/mm_virtual.h"
#include "api/io/io_device.h"
#include "api/io/io_dma_pofx.h"
#include "api/io/io_driver_ext.h"
#include "api/io/io_removelock_wdm.h"
#include "api/nt/nt_query.h"
#include "api/nt/nt_file.h"
#include "api/nt/nt_registry.h"
#include "api/nt/nt_reg_notify.h"
#include "api/nt/nt_memory.h"
#include "core/registry/virtual_fs.h"
#include "api/rtl/rtl_string.h"
#include "api/rtl/rtl_misc.h"
#include "api/rtl/rtl_registry.h"
#include "api/rtl/rtl_bitmap_avl.h"
#include "api/rtl/rtl_rbtree_hash.h"
#include "api/rtl/rtl_ver_crt.h"
#include "api/ps/se_token.h"
#include "api/ps/se_sddl.h"
#include "api/ps/se_security_ops.h"
#include "api/ps/ci_hal_counters.h"
#include "api/ke/ke_cpu_pmu.h"
#include "api/ps/ob_se_ext.h"
#include "api/mm/mm_ex_ext.h"
#include "api/rtl/rtl_generic_ext.h"
#include "api/io/io_misc_ext.h"
#include "api/etw/io_wmi_power.h"
#include "api/nt/nt_ktm.h"
#include "api/ob/cm_callback.h"
#include "core/debug/dbg_misc.h"
#include "core/debug/dbg_bugcheck.h"
#include "api/io/flt_filter.h"
#include "api/io/flt_ecp_and_info.h"
#include "api/io/flt_pushlock_name.h"
#include "api/rtl/crt_string.h"
#include "core/debug/dbg_print.h"
#include "core/exec/timing_spoof.h"
#include "api/tbs/tbs_tpm.h"
#include "api/cng/cng_bcrypt.h"
#include "api/etw/etw_trace.h"
#include "api/etw/pcw_counters.h"
#include "api/etw/wpp_wmi.h"
#include "api/ex/ex_wnf_feature.h"
#include "api/wdf/wdf_loader.h"
#include "api/net/net_ndis.h"
#include "api/net/net_ndis_ext.h"
#include "api/net/net_nmr.h"
#include "api/net/net_wfp_wsk.h"
#include <intrin.h>

namespace {
std::mutex gAcpiMu;
std::unordered_map<uint64_t, uint64_t> gAcpiCachedTables;
} // namespace

static bool IsEffectiveGuestCpuAmd() {
    const auto& Prof = KevlarTelemetry::GetProfileRef();
    if (Prof.Loaded && !Prof.CpuVendor.empty()) {
        return Prof.CpuVendor == "AuthenticAMD";
    }
    if (UnicornEmu::IntelCpuSpoofEnabled) {
        return false;
    }
    static const bool sHostIsAmd = []() {
        int CpuInfo[4] = {};
        __cpuid(CpuInfo, 0);
        return (uint32_t)CpuInfo[1] == 0x68747541u && // "Auth"
               (uint32_t)CpuInfo[3] == 0x69746E65u && // "enti"
               (uint32_t)CpuInfo[2] == 0x444D4163u;   // "cAMD"
    }();
    return sHostIsAmd;
}

static uint64_t h_HalGetBusDataByOffset(uint64_t BusDataType, uint64_t BusNumber, uint64_t SlotNumber, PVOID Buffer, uint64_t Offset, uint64_t Length) {
    if (!Buffer || Length == 0)
        return 0;
    auto* HostBuf = UcPtr(Buffer);
    if (!HostBuf)
        return 0;
    // BusDataType == 4 is PCIConfiguration; PCI_SLOT_NUMBER packs DeviceNumber in bits 0..4 and FunctionNumber in bits 5..7
    if (BusDataType == 4) {
        uint32_t Dev = (uint32_t)(SlotNumber & 0x1Fu);
        uint32_t Func = (uint32_t)((SlotNumber >> 5) & 0x7u);
        return UnicornEmu::ReadSyntheticPciConfigBytes(
            (uint32_t)BusNumber, Dev, Func, (uint32_t)Offset, HostBuf, (uint32_t)Length);
    }
    return 0;
}

static uint64_t h_HalAcpiGetTableEx(uint64_t Arg0, uint64_t Arg1, uint64_t Arg2, uint64_t Arg3) {
    uint32_t Cand0 = (uint32_t)Arg0;
    uint32_t Cand1 = (uint32_t)Arg1;
    auto IsKnownSig = [](uint32_t S) -> bool {
        return S == 0x52414D44u || S == 0x53525649u || S == 0x324D5054u ||
               S == 0x4746434Du || S == 0x43495041u || S == 0x54455048u;
    };
    uint32_t Sig = (Cand0 != 0 && IsKnownSig(Cand0)) ? Cand0 : ((Cand1 != 0) ? Cand1 : Cand0);
    const bool IsAmd = IsEffectiveGuestCpuAmd();
    Logger::Log("{GRY}\tHalAcpiGetTableEx: sig=0x%x (arg0=0x%x arg1=0x%x arg2=0x%llx arg3=0x%llx amd=%d){RESET}\n",
        Sig, Cand0, Cand1, Arg2, Arg3, (int)IsAmd);

    uc_engine* TargetUc = UnicornThread::GetCurrentEngine();
    if (!TargetUc) TargetUc = UnicornEmu::PrimaryEngine;
    if (!IsKnownSig(Sig) || !TargetUc ||
        (IsAmd && Sig == 0x52414D44u) || (!IsAmd && Sig == 0x53525649u) ||
        (KevlarGlobal::DisableTpm && Sig == 0x324D5054u)) {
        Logger::Log("{GRY}\tHalAcpiGetTableEx: sig=0x%x -> NULL{RESET}\n", Sig);
        return 0;
    }

    std::lock_guard<std::mutex> Lk(gAcpiMu);
    const uint32_t CpuCnt = KevlarGlobal::GetVirtualProcessorCount();
    uint64_t CacheKey = ((uint64_t)CpuCnt << 40) |
                        ((uint64_t)(KevlarGlobal::DisableTpm ? 2 : 0) << 32) |
                        ((uint64_t)(IsAmd ? 1 : 0) << 32) | (uint64_t)Sig;
    auto It = gAcpiCachedTables.find(CacheKey);
    if (It != gAcpiCachedTables.end()) {
        return It->second;
    }

    std::vector<uint8_t> Tbl;
    if (Sig == 0x52414D44u) { // 'DMAR' (Intel VT-d)
        Tbl.assign(72u, 0u);
        Tbl[36] = 38u; // HostAddressWidth (39-bit)
        Tbl[37] = 1u;  // Flags: INTR_REMAP
        WriteLe<uint16_t>(Tbl.data() + 48, static_cast<uint16_t>(0u));
        WriteLe<uint16_t>(Tbl.data() + 50, static_cast<uint16_t>(24u));
        Tbl[52] = 1u;
        WriteLe<uint16_t>(Tbl.data() + 54, static_cast<uint16_t>(0u));
        WriteLe<uint64_t>(Tbl.data() + 56, static_cast<uint64_t>(0xFED90000ULL));
    } else if (Sig == 0x53525649u) { // 'IVRS' (AMD-Vi)
        Tbl.assign(48u, 0u);
        WriteLe<uint32_t>(Tbl.data() + 36, static_cast<uint32_t>(0x00203043u));
    } else if (Sig == 0x324D5054u) { // 'TPM2'
        Tbl.assign(52u, 0u);
        WriteLe<uint64_t>(Tbl.data() + 40, static_cast<uint64_t>(0xFED40040ULL));
        WriteLe<uint32_t>(Tbl.data() + 48, static_cast<uint32_t>(7u));
    } else if (Sig == 0x43495041u) { // 'APIC' (MADT)
        Tbl.assign(44u + CpuCnt * 8u + 12u, 0u);
        WriteLe<uint32_t>(Tbl.data() + 36, static_cast<uint32_t>(0xFEE00000u)); // LocalApicAddress
        WriteLe<uint32_t>(Tbl.data() + 40, static_cast<uint32_t>(1u));          // PCAT_COMPAT
        size_t Off = 44u;
        for (uint32_t C = 0; C < CpuCnt; ++C) {
            Tbl[Off + 0] = 0u; // Processor Local APIC
            Tbl[Off + 1] = 8u;
            Tbl[Off + 2] = (uint8_t)C;
            Tbl[Off + 3] = (uint8_t)C;
            WriteLe<uint32_t>(Tbl.data() + Off + 4, static_cast<uint32_t>(1u)); // Enabled
            Off += 8u;
        }
        Tbl[Off + 0] = 1u; Tbl[Off + 1] = 12u;
        WriteLe<uint32_t>(Tbl.data() + Off + 4, static_cast<uint32_t>(0xFEC00000u)); // IoApicAddress
    } else if (Sig == 0x54455048u) { // 'HPET'
        Tbl.assign(56u, 0u);
        WriteLe<uint32_t>(Tbl.data() + 36, static_cast<uint32_t>(0x8086A201u)); // EventTimerBlockId
        Tbl[40] = 0u;                                // AddressSpaceId (SystemMemory)
        Tbl[41] = 64u;                               // RegisterBitWidth
        Tbl[42] = 0u;                                // RegisterBitOffset
        Tbl[43] = 0u;                                // AccessSize
        WriteLe<uint64_t>(Tbl.data() + 44, static_cast<uint64_t>(0xFED00000ULL)); // BaseAddress
        Tbl[52] = 0u;                                // HpetNumber
        WriteLe<uint16_t>(Tbl.data() + 53, static_cast<uint16_t>(0x0080u));     // MinimumClockTick
    } else { // 'MCFG'
        Tbl.assign(60u, 0u);
        WriteLe<uint64_t>(Tbl.data() + 44, static_cast<uint64_t>(0xE0000000ULL));
        Tbl[55] = 0xFFu;
    }

    WriteLe<uint32_t>(Tbl.data() + 0, static_cast<uint32_t>(Sig));
    WriteLe<uint32_t>(Tbl.data() + 4, static_cast<uint32_t>((uint32_t)Tbl.size()));
    Tbl[8] = 1u;
    memcpy(Tbl.data() + 10, "ALASKA", 6);
    memcpy(Tbl.data() + 16, "A M I   ", 8);
    WriteLe<uint32_t>(Tbl.data() + 24, static_cast<uint32_t>(0x01072009u));
    WriteLe<uint32_t>(Tbl.data() + 28, static_cast<uint32_t>(0x20494D41u));
    WriteLe<uint32_t>(Tbl.data() + 32, static_cast<uint32_t>(0x00010013u));
    Tbl[9] = 0u;
    uint8_t Sum = 0u;
    for (uint8_t B : Tbl) Sum = (uint8_t)(Sum + B);
    Tbl[9] = (uint8_t)(0u - Sum);

    uint64_t UcAddr = UnicornMem::AllocateVariable(TargetUc, Tbl.size(), "HalAcpiTable");
    if (!UcAddr) return 0;
    void* Host = UnicornMem::UcToHost(UcAddr);
    if (!Host) return 0;
    memcpy(Host, Tbl.data(), Tbl.size());
    gAcpiCachedTables[CacheKey] = UcAddr;
    Logger::Log("{GRN}\tHalAcpiGetTableEx: sig=0x%x -> UC 0x%llx (%zu B){RESET}\n", Sig, UcAddr, Tbl.size());
    return UcAddr;
}

static uint64_t h_GetIfTable2(uint64_t OutTablePtr) {
    auto HostOut = UcPtr((uint64_t*)OutTablePtr);
    if (!HostOut) return 0xC000000DULL;
    uc_engine* TargetUc = UnicornThread::GetCurrentEngine();
    if (!TargetUc) TargetUc = UnicornEmu::PrimaryEngine;
    if (!TargetUc) {
        *HostOut = 0;
        return 0xC00000BBULL;
    }
    constexpr size_t kTableBytes = 0x550u;
    uint64_t TableUc = UnicornMem::AllocateVariable(TargetUc, kTableBytes, "MIB_IF_TABLE2");
    if (!TableUc) {
        *HostOut = 0;
        return 0xC000009AULL;
    }
    uint8_t* Buf = (uint8_t*)UnicornMem::UcToHost(TableUc);
    if (!Buf) {
        *HostOut = 0;
        return 0xC0000001ULL;
    }
    memset(Buf, 0, kTableBytes);
    WriteLe<uint32_t>(Buf + 0x00, static_cast<uint32_t>(1u)); // NumEntries = 1
    uint8_t* Row = Buf + 0x08;     // MIB_IF_ROW2 (0x548 B)
    WriteLe<uint64_t>(Row + 0x000, static_cast<uint64_t>((6ULL << 48) | (1ULL << 24)));
    WriteLe<uint32_t>(Row + 0x008, static_cast<uint32_t>(1u));
    WriteLe<uint32_t>(Row + 0x00C, static_cast<uint32_t>(0x7A1B3C01u));
    WriteLe<uint16_t>(Row + 0x010, static_cast<uint16_t>(0x4E22u));
    WriteLe<uint16_t>(Row + 0x012, static_cast<uint16_t>(0x4488u));
    static const wchar_t kAlias[] = L"Ethernet";
    static const wchar_t kDesc[] = L"PCIe GbE Family Controller";
    memcpy(Row + 0x01C, kAlias, sizeof(kAlias));
    memcpy(Row + 0x21E, kDesc, sizeof(kDesc));
    const bool IsAmd = IsEffectiveGuestCpuAmd();
    const uint8_t AmdMac[6] = { 0x74, 0x56, 0x3C, 0x82, 0x1B, 0x44 };
    const uint8_t IntelMac[6] = { 0xD8, 0xBB, 0xC1, 0x4A, 0x71, 0x09 };
    const uint8_t* Mac = IsAmd ? AmdMac : IntelMac;
    WriteLe<uint32_t>(Row + 0x420, static_cast<uint32_t>(6u));
    memcpy(Row + 0x424, Mac, 6u);
    memcpy(Row + 0x444, Mac, 6u);
    WriteLe<uint32_t>(Row + 0x464, static_cast<uint32_t>(1500u));
    WriteLe<uint32_t>(Row + 0x468, static_cast<uint32_t>(6u));
    WriteLe<uint32_t>(Row + 0x470, static_cast<uint32_t>(0u));
    WriteLe<uint32_t>(Row + 0x474, static_cast<uint32_t>(14u));
    Row[0x478] = 1u;
    WriteLe<uint32_t>(Row + 0x484, static_cast<uint32_t>(1u));
    WriteLe<uint32_t>(Row + 0x488, static_cast<uint32_t>(1u));
    WriteLe<uint32_t>(Row + 0x48C, static_cast<uint32_t>(1u));
    WriteLe<uint64_t>(Row + 0x4A8, static_cast<uint64_t>(1000000000ULL));
    WriteLe<uint64_t>(Row + 0x4B0, static_cast<uint64_t>(1000000000ULL));
    *HostOut = TableUc;
    Logger::Log("{GRN}\tGetIfTable2: -> UC 0x%llx (NumEntries=1, amd=%d){RESET}\n", TableUc, (int)IsAmd);
    return 0;
}

static uint64_t h_FreeMibTable(uint64_t Table) {
    Logger::Log("{GRY}\tFreeMibTable: table=0x%llx{RESET}\n", Table);
    if (Table && UnicornMem::IsTracked(Table)) {
        auto* Uc = UnicornThread::GetCurrentEngine();
        if (!Uc) Uc = UnicornEmu::PrimaryEngine;
        UnicornMem::FreePool(Uc, Table);
    }
    return 0;
}

static uint64_t h_KeSetBasePriorityThread(uint64_t Thread, uint64_t Increment) {
    Logger::Log("{GRY}\tKeSetBasePriorityThread: thread=0x%llx inc=%lld{RESET}\n", Thread, (long long)Increment);
    return 0;
}

static std::wstring ReadUcWstr(uint64_t UcStrAddr) {
    if (!UcStrAddr) return L"(null)";
    auto HostStr = UcPtr((const wchar_t*)UcStrAddr);
    if (!HostStr) return L"(unmapped)";
    std::wstring Out;
    for (size_t I = 0; I < 260; I++) {
        wchar_t C = HostStr[I];
        if (C == 0) break;
        Out.push_back(C);
    }
    return Out;
}

static uint64_t h_RpcBindingCreateW(uint64_t TemplateUc, uint64_t SecurityUc, uint64_t OptionsUc, uint64_t OutBindingUc) {
    (void)SecurityUc;
    (void)OptionsUc;
    auto HostTpl = UcPtr((const uint8_t*)TemplateUc);
    ULONG ProtoSeq = HostTpl ? ReadLe<ULONG>(HostTpl + 0x08) : 0;
    std::wstring NetAddr = HostTpl ? ReadUcWstr(ReadLe<uint64_t>(HostTpl + 0x10)) : L"(null)";
    std::wstring Endpoint = HostTpl ? ReadUcWstr(ReadLe<uint64_t>(HostTpl + 0x18)) : L"(null)";
    auto HostOut = UcPtr((uint64_t*)OutBindingUc);
    if (HostOut) *HostOut = 0xFACE9001ULL;
    Logger::Log("{CYN}\t[MSRPC] RpcBindingCreateW: proto=%u net=%ls endpoint=%ls -> handle 0xFACE9001{RESET}\n",
        ProtoSeq, NetAddr.c_str(), Endpoint.c_str());
    return 0;
}

static uint64_t h_RpcAsyncInitializeHandle(uint64_t AsyncUc, uint64_t Size) {
    auto HostAsync = UcPtr((uint8_t*)AsyncUc);
    if (!HostAsync || Size != 0x58) return 0xC000000DULL;
    memset(HostAsync, 0, 0x58);
    WriteLe<uint32_t>(HostAsync + 0, static_cast<uint32_t>(0x58u));
    WriteLe<uint64_t>(HostAsync + 4, static_cast<uint64_t>(0x43595341ULL));
    Logger::Log("{GRY}\t[MSRPC] RpcAsyncInitializeHandle: async=0x%llx size=0x%llx -> 0{RESET}\n", AsyncUc, Size);
    return 0;
}

static uint64_t h_RpcBindingBind(uint64_t AsyncUc, uint64_t Binding, uint64_t IfSpecUc) {
    (void)AsyncUc;
    auto HostIf = UcPtr((const uint8_t*)IfSpecUc);
    if (HostIf) {
        auto G = (const GUID*)(HostIf + 4);
        Logger::Log("{CYN}\t[MSRPC] RpcBindingBind: binding=0x%llx if={%08lX-%04hX-%04hX-%02hhX%02hhX-%02hhX%02hhX%02hhX%02hhX%02hhX%02hhX} -> RPC_NT_SERVER_UNAVAILABLE{RESET}\n",
            Binding, G->Data1, G->Data2, G->Data3,
            G->Data4[0], G->Data4[1], G->Data4[2], G->Data4[3],
            G->Data4[4], G->Data4[5], G->Data4[6], G->Data4[7]);
    } else {
        Logger::Log("{CYN}\t[MSRPC] RpcBindingBind: binding=0x%llx -> RPC_NT_SERVER_UNAVAILABLE{RESET}\n", Binding);
    }
    return 0xC0020017ULL;
}

static uint64_t h_RpcAsyncCancelCall(uint64_t AsyncUc, uint64_t Abort) {
    Logger::Log("{GRY}\t[MSRPC] RpcAsyncCancelCall: async=0x%llx abort=%llu -> 0{RESET}\n", AsyncUc, Abort);
    return 0;
}

static uint64_t h_RpcAsyncCompleteCall(uint64_t AsyncUc, uint64_t ReplyUc) {
    (void)ReplyUc;
    Logger::Log("{GRY}\t[MSRPC] RpcAsyncCompleteCall: async=0x%llx -> RPC_NT_SERVER_UNAVAILABLE{RESET}\n", AsyncUc);
    return 0xC0020017ULL;
}

static uint64_t h_RpcBindingFree(uint64_t BindingUc) {
    auto HostB = UcPtr((uint64_t*)BindingUc);
    if (HostB) *HostB = 0;
    return 0;
}

static uint64_t h_RpcBindingUnbind(uint64_t Binding) {
    (void)Binding;
    return 0;
}

static uint64_t h_TdiRegisterPnPHandlers(uint64_t ClientInterfaceInfo, uint64_t InterfaceInfoSize, uint64_t BindingHandleUc) {
    (void)ClientInterfaceInfo;
    auto HostOut = BindingHandleUc ? UcPtr((uint64_t*)BindingHandleUc) : nullptr;
    if (HostOut) *HostOut = 0x7D10001ULL;
    Logger::Log("{CYN}\t[TDI] TdiRegisterPnPHandlers: info=0x%llx size=%llu -> handle 0x7D10001{RESET}\n",
        ClientInterfaceInfo, InterfaceInfoSize);
    return 0;
}

static uint64_t h_TdiDeregisterPnPHandlers(uint64_t BindingHandle) {
    Logger::Log("{GRY}\t[TDI] TdiDeregisterPnPHandlers: handle=0x%llx -> 0{RESET}\n", BindingHandle);
    return 0;
}

static uint64_t h_FsRtlNumberOfRunsInBaseMcb(uint64_t Mcb) {
    (void)Mcb;
    return 0;
}

static uint64_t h_FsRtlIsExtentDangling(uint64_t Arg0, uint64_t Arg1, uint64_t Arg2) {
    (void)Arg0; (void)Arg1; (void)Arg2;
    return 0;
}

static uint64_t h_IoGetFsTrackOffsetState(uint64_t Irp, uint64_t StateOut) {
    (void)Irp;
    if (StateOut) {
        if (auto* HostOut = (uint64_t*)UnicornMem::UcToHost(StateOut))
            *HostOut = 0;
    }
    return 0;
}

static void h_HalRequestSoftwareInterrupt(uint8_t RequestIrql) {
    (void)RequestIrql;
}

static void h_HalInitializeOnResume() {
}

static uint64_t h_HvlInvokeHypercall(uint64_t Control, uint64_t InputPa, uint64_t OutputPa) {
    (void)Control; (void)InputPa; (void)OutputPa;
    return 0x0001ULL; // HV_STATUS_INVALID_HYPERCALL_CODE
}

static void h_RtlGetDefaultCodePage(PUSHORT AnsiCodePage, PUSHORT OemCodePage) {
    auto HostAnsi = AnsiCodePage ? UcPtr(AnsiCodePage) : nullptr;
    auto HostOem = OemCodePage ? UcPtr(OemCodePage) : nullptr;
    if (HostAnsi) *HostAnsi = NlsAnsiCodePage ? NlsAnsiCodePage : (USHORT)1252;
    if (HostOem) *HostOem = NlsOemCodePage ? NlsOemCodePage : (USHORT)437;
}

static BOOLEAN h_HalQueryRealTimeClock(PTIME_FIELDS TimeFields) {
    auto* HostTf = TimeFields ? UcPtr(TimeFields) : nullptr;
    if (!HostTf)
        return FALSE;
    LARGE_INTEGER NowSys{};
    NowSys.QuadPart = GetVirtualSystemTime100Ns();
    using FnRtlTimeToTimeFields = void(NTAPI*)(PLARGE_INTEGER, PTIME_FIELDS);
    static auto Fn = (FnRtlTimeToTimeFields)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlTimeToTimeFields");
    if (!Fn)
        return FALSE;
    TIME_FIELDS LocalTf{};
    Fn(&NowSys, &LocalTf);
    *HostTf = LocalTf;
    return TRUE;
}

static BOOLEAN h_HalSetRealTimeClock(PTIME_FIELDS TimeFields) {
    auto* HostTf = TimeFields ? UcPtr(TimeFields) : nullptr;
    if (!HostTf)
        return FALSE;
    using FnRtlTimeFieldsToTime = BOOLEAN(NTAPI*)(PTIME_FIELDS, PLARGE_INTEGER);
    static auto Fn = (FnRtlTimeFieldsToTime)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlTimeFieldsToTime");
    if (!Fn)
        return FALSE;
    TIME_FIELDS LocalTf = *HostTf;
    LARGE_INTEGER Li{};
    if (!Fn(&LocalTf, &Li) || Li.QuadPart <= 0)
        return FALSE;
    int64_t NewSys = Li.QuadPart;
    SetVirtualSystemTime100Ns(NewSys, nullptr);
    Logger::Log("{GRN}\tHalSetRealTimeClock: updated hermetic virtual SystemTime -> %lld{RESET}\n", (long long)NewSys);
    return TRUE;
}

static uint64_t h_PsReferenceProcessFilePointer(uint64_t Process, uint64_t OutFilePointer) {
    auto HostOut = OutFilePointer ? UcPtr((PVOID*)OutFilePointer) : nullptr;
    if (!Process || !HostOut)
        return 0xC000000DULL; // STATUS_INVALID_PARAMETER
    const auto* HostProc = (const _EPROCESS*)UnicornMem::UcToHost(Process);
    if (!HostProc) {
        *HostOut = nullptr;
        return 0xC000000DULL;
    }

    uint64_t Pid = (uint64_t)(uintptr_t)OsLayout::GetProcessId(HostProc);
    char NarrowImg[16] = {};
    memcpy(NarrowImg, OsLayout::GetProcessImageFileName(HostProc), 15);
    NarrowImg[15] = '\0';

    std::wstring DosPath, NtPath, RelPath;
    if (NarrowImg[0] != '\0' && !KevlarGlobal::HostProcName.empty() &&
        _stricmp(NarrowImg, KevlarGlobal::HostProcName.c_str()) == 0 && !KevlarGlobal::HostProcPathW.empty()) {
        std::wstring Raw = KevlarGlobal::HostProcPathW;
        if (_wcsnicmp(Raw.c_str(), L"\\??\\", 4) == 0) Raw = Raw.substr(4);
        DosPath = (Raw.size() >= 2 && Raw[1] == L':') ? Raw : (L"C:\\" + Raw);
        RelPath = (DosPath.size() >= 2 && DosPath[1] == L':') ? DosPath.substr(2) : (L"\\" + DosPath);
        NtPath = L"\\Device\\HarddiskVolume3" + RelPath;
    } else if (Pid == 4 || NarrowImg[0] == '\0' || _stricmp(NarrowImg, "System") == 0) {
        RelPath = L"\\Windows\\System32\\ntoskrnl.exe";
        DosPath = L"C:" + RelPath;
        NtPath = L"\\Device\\HarddiskVolume3" + RelPath;
    } else if (_stricmp(NarrowImg, "explorer.exe") == 0) {
        RelPath = L"\\Windows\\explorer.exe";
        DosPath = L"C:" + RelPath;
        NtPath = L"\\Device\\HarddiskVolume3" + RelPath;
    } else {
        std::wstring WideImg;
        for (size_t I = 0; NarrowImg[I] != '\0'; ++I) WideImg.push_back((wchar_t)(unsigned char)NarrowImg[I]);
        RelPath = L"\\Windows\\System32\\" + WideImg;
        DosPath = L"C:" + RelPath;
        NtPath = L"\\Device\\HarddiskVolume3" + RelPath;
    }

    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;
    const size_t RelBytes = (RelPath.size() + 1) * sizeof(wchar_t);
    const size_t TotalAlloc = sizeof(_FILE_OBJECT) + RelBytes + 16u;
    uint64_t FakeFileObj = UnicornMem::AllocateVariable(Uc, TotalAlloc, "ProcessFileObject");
    auto* HostFo = FakeFileObj ? (_FILE_OBJECT*)UnicornMem::UcToHost(FakeFileObj) : nullptr;
    if (!FakeFileObj || !HostFo) {
        *HostOut = nullptr;
        return 0xC000009AULL;
    }
    memset(HostFo, 0, TotalAlloc);
    HostFo->Type = 5;
    HostFo->Size = sizeof(_FILE_OBJECT);
    uint64_t StrUc = FakeFileObj + sizeof(_FILE_OBJECT);
    memcpy((uint8_t*)HostFo + sizeof(_FILE_OBJECT), RelPath.c_str(), RelBytes);
    HostFo->FileName.Length = (USHORT)(RelPath.size() * sizeof(wchar_t));
    HostFo->FileName.MaximumLength = (USHORT)RelBytes;
    HostFo->FileName.Buffer = (PWSTR)StrUc;
    ObjectDirectoryManager::RegisterNamedObjectPath(FakeFileObj, NtPath, DosPath);
    *HostOut = (PVOID)FakeFileObj;
    return 0;
}

static uint64_t h_ObGetObjectType(uint64_t Object) {
    if (!Object) return 0;
    if (Object == DRIVER_OBJ_BASE_UC) return (uint64_t)::IoDriverObjectType;
    if (Object == ETHREAD_BASE_UC) return (uint64_t)::PsThreadType;
    if (Object == EPROCESS_BASE_UC) return (uint64_t)::PsProcessType;
    if (SectionHandleManager::ResolveSectionObjectToHandle(Object) != nullptr) return (uint64_t)::MmSectionObjectType;
    {
        std::wstring EvName;
        if (ObjectDirectoryManager::LookupEventNameByHandleOrUc(Object, EvName)) return (uint64_t)::ExEventObjectType;
    }
    if (IsSyntheticThreadAddress(Object)) return (uint64_t)::PsThreadType;
    if (IsSyntheticProcessAddress(Object)) return (uint64_t)::PsProcessType;
    if (const auto* HostBytes = (const uint8_t*)UnicornMem::UcToHost(Object)) {
        int16_t ObjType16 = ReadLe<int16_t>(HostBytes + 0);
        uint8_t DispType8 = HostBytes[0];
        uint16_t Size = ReadLe<uint16_t>(HostBytes + 2);
        if (ObjType16 == 3 && Size >= sizeof(_DEVICE_OBJECT)) return (uint64_t)::IoDeviceObjectType;
        if (ObjType16 == 4 && Size >= sizeof(_DRIVER_OBJECT)) return (uint64_t)::IoDriverObjectType;
        if (ObjType16 == 5 && Size >= 0x80) return (uint64_t)::IoFileObjectType;
        if (DispType8 == 6) return (uint64_t)::PsThreadType;
        if ((DispType8 == 0 || DispType8 == 1) && HostBytes[2] == 6) return (uint64_t)::ExEventObjectType;
        if (DispType8 == 2) return (uint64_t)::ExMutantObjectType;
        if (DispType8 == 5 && HostBytes[2] <= 8) return (uint64_t)::ExSemaphoreObjectType;
        if (DispType8 == 8 || DispType8 == 9) return (uint64_t)::ExTimerObjectType;
    }
    return (uint64_t)::PsProcessType;
}

static void* h_memset(void* Dst, int Val, size_t Count) {
    if (!Dst || Count == 0) return Dst;
    auto* CurUc = UnicornThread::GetCurrentEngine();
    if (!CurUc) CurUc = UnicornEmu::PrimaryEngine;
    uint64_t CurVa = (uint64_t)Dst;
    size_t Rem = Count;
    const bool HasCr3Ov = GuestPageTables::HasAnyCr3Overrides();
    uint8_t FillBuf[4096];
    bool FillInit = false;
    while (Rem > 0) {
        if (!HasCr3Ov && !GuestPageTables::IsSelfRefVa(CurVa) && !GuestPageTables::IsPfnDatabaseVa(CurVa)) {
            uint64_t Base = 0, AllocSize = 0;
            void* Host = nullptr;
            if (UnicornMem::FindAllocation(CurVa, Base, Host, AllocSize) && Host) {
                size_t Contig = (size_t)((Base + AllocSize) - CurVa);
                size_t Chunk = (Rem < Contig) ? Rem : Contig;
                if (CurVa < GuestPageTables::kSelfRefWindowStart && CurVa + Chunk > GuestPageTables::kSelfRefWindowStart)
                    Chunk = (size_t)(GuestPageTables::kSelfRefWindowStart - CurVa);
                if (CurVa < GuestPageTables::kPfnDatabaseBaseVa && CurVa + Chunk > GuestPageTables::kPfnDatabaseBaseVa)
                    Chunk = (size_t)(GuestPageTables::kPfnDatabaseBaseVa - CurVa);
                memset(static_cast<uint8_t*>(Host) + (CurVa - Base), Val, Chunk);
                CurVa += Chunk;
                Rem -= Chunk;
                continue;
            }
        }
        size_t PageRem = (size_t)(0x1000ULL - (CurVa & 0xFFFULL));
        size_t Chunk = (Rem < PageRem) ? Rem : PageRem;
        if (void* HostChunk = UnicornMem::ResolveGuestToHost(CurVa)) {
            memset(HostChunk, Val, Chunk);
        } else if (CurUc) {
            if (!FillInit) {
                memset(FillBuf, Val, sizeof(FillBuf));
                FillInit = true;
            }
            uc_mem_write(CurUc, CurVa, FillBuf, Chunk);
        }
        CurVa += Chunk;
        Rem -= Chunk;
    }
    return Dst;
}

static NTSTATUS h_PspCreateThread(
    PHANDLE ThreadHandle,
    ULONG DesiredAccess,
    OBJECT_ATTRIBUTES* ObjectAttributes,
    HANDLE ProcessHandle,
    PVOID TargetProcess,
    PVOID CreateInfo,
    PVOID ClientId,
    PVOID ThreadContext,
    PVOID InitialTeb,
    BOOLEAN CreateSuspended,
    PVOID StartRoutine,
    PVOID StartContext,
    PVOID ThreadObject) {
    uint64_t Sr = (uint64_t)StartRoutine;
    uint64_t SrRva = (Sr >= DRIVER_BASE_UC && Sr < DRIVER_BASE_UC + 0x10000000ULL) ? (Sr - DRIVER_BASE_UC) : Sr;
    Logger::Log("{GRN}\tPspCreateThread: StartRoutine=0x%llx (rva=0x%llx) StartContext=0x%llx TargetProc=0x%llx{RESET}\n",
        Sr, SrRva, (uint64_t)StartContext, (uint64_t)TargetProcess);
    return h_PsCreateSystemThread(ThreadHandle, DesiredAccess, ObjectAttributes, ProcessHandle, ClientId, StartRoutine, StartContext);
}

static NTSTATUS h_IoGetDeviceObjectPointer(
    PUNICODE_STRING ObjectName,
    ACCESS_MASK DesiredAccess,
    PVOID* FileObject,
    PVOID* DeviceObject) {
    auto HostName = ObjectName ? UcPtr(ObjectName) : nullptr;
    PWSTR Buf = (HostName && HostName->Buffer) ? UcPtr(HostName->Buffer) : nullptr;
    std::wstring NameStr = (Buf && HostName->Length > 0)
        ? std::wstring(Buf, HostName->Length / sizeof(wchar_t))
        : L"";

    auto HostFo = FileObject ? UcPtr(FileObject) : nullptr;
    auto HostDo = DeviceObject ? UcPtr(DeviceObject) : nullptr;
    if (HostFo) *HostFo = nullptr;
    if (HostDo) *HostDo = nullptr;

    if (NameStr.empty())
        return (NTSTATUS)0xC0000033; // STATUS_OBJECT_NAME_INVALID

    uint64_t DevUc = DeviceTracker::FindOrCreateSystemDeviceByName(NameStr);
    auto* Uc = UnicornThread::GetCurrentEngine();
    if (!Uc) Uc = UnicornEmu::PrimaryEngine;

    if (DevUc && Uc) {
        uint64_t TopDevUc = (uint64_t)h_IoGetAttachedDevice((_DEVICE_OBJECT*)DevUc);
        if (!TopDevUc) TopDevUc = DevUc;
        uint64_t FoUc = UnicornMem::AllocateVariable(Uc, sizeof(_FILE_OBJECT), "SyntheticDevFileObj");
        if (auto* FoHost = (_FILE_OBJECT*)UnicornMem::UcToHost(FoUc)) {
            memset(FoHost, 0, sizeof(_FILE_OBJECT));
            FoHost->Type = 5;
            FoHost->Size = sizeof(_FILE_OBJECT);
            FoHost->DeviceObject = (_DEVICE_OBJECT*)DevUc;
            FoHost->ReadAccess = ((DesiredAccess & (GENERIC_READ | GENERIC_ALL | FILE_READ_DATA | MAXIMUM_ALLOWED)) != 0) ? 1 : 0;
            FoHost->WriteAccess = ((DesiredAccess & (GENERIC_WRITE | GENERIC_ALL | FILE_WRITE_DATA | FILE_APPEND_DATA | MAXIMUM_ALLOWED)) != 0) ? 1 : 0;
            FoHost->DeleteAccess = ((DesiredAccess & (GENERIC_ALL | DELETE | MAXIMUM_ALLOWED)) != 0) ? 1 : 0;
        }
        ObjectDirectoryManager::RegisterNamedObjectPath(FoUc, NameStr);
        if (HostFo) *HostFo = (PVOID)FoUc;
        if (HostDo) *HostDo = (PVOID)TopDevUc;
        Logger::Log("{GRN}\tIoGetDeviceObjectPointer: %ls access=%08x -> TopDev=0x%llx (Base=0x%llx) File=0x%llx{RESET}\n",
            NameStr.c_str(), DesiredAccess, TopDevUc, DevUc, FoUc);
        return 0;
    }

    Logger::Log("{CYN}\tIoGetDeviceObjectPointer: %ls access=%08x -> STATUS_OBJECT_NAME_NOT_FOUND{RESET}\n",
        NameStr.c_str(), DesiredAccess);
    return 0xC0000034; // STATUS_OBJECT_NAME_NOT_FOUND
}


void ntoskrnl_provider::RegisterExtraStubs() {
    Provider::AddFuncImpl("FsRtlNumberOfRunsInBaseMcb", h_FsRtlNumberOfRunsInBaseMcb);
    Provider::AddFuncImpl("FsRtlIsExtentDangling", h_FsRtlIsExtentDangling);
    Provider::AddFuncImpl("IoGetFsTrackOffsetState", h_IoGetFsTrackOffsetState);
    Provider::AddFuncImpl("HalRequestSoftwareInterrupt", h_HalRequestSoftwareInterrupt);
    Provider::AddFuncImpl("HalInitializeOnResume", h_HalInitializeOnResume);
    Provider::AddFuncImpl("HvlInvokeHypercall", h_HvlInvokeHypercall);
    Provider::AddFuncImpl("RtlGetDefaultCodePage", h_RtlGetDefaultCodePage);
    Provider::AddFuncImpl("PsReferenceProcessFilePointer", h_PsReferenceProcessFilePointer);
    Provider::AddFuncImpl("ObGetObjectType", h_ObGetObjectType);
    CngBcrypt::Register();
    Provider::AddFuncImpl("HalGetBusDataByOffset", h_HalGetBusDataByOffset);
    Provider::AddFuncImpl("HalAcpiGetTableEx", h_HalAcpiGetTableEx);
    Provider::AddFuncImpl("HalQueryRealTimeClock", h_HalQueryRealTimeClock);
    Provider::AddFuncImpl("HalSetRealTimeClock", h_HalSetRealTimeClock);
    Provider::AddFuncImpl("memset", h_memset);
    Provider::AddFuncImpl("PspCreateThread", h_PspCreateThread);
    Provider::AddFuncImpl("IoGetDeviceObjectPointer", h_IoGetDeviceObjectPointer);
    Provider::AddFuncImpl("GetIfTable2", h_GetIfTable2);
    Provider::AddFuncImpl("FreeMibTable", h_FreeMibTable);
    Provider::AddFuncImpl("KeSetBasePriorityThread", h_KeSetBasePriorityThread);
    Provider::AddFuncImpl("RpcBindingCreateW", h_RpcBindingCreateW);
    Provider::AddFuncImpl("RpcAsyncInitializeHandle", h_RpcAsyncInitializeHandle);
    Provider::AddFuncImpl("RpcBindingBind", h_RpcBindingBind);
    Provider::AddFuncImpl("RpcAsyncCancelCall", h_RpcAsyncCancelCall);
    Provider::AddFuncImpl("RpcAsyncCompleteCall", h_RpcAsyncCompleteCall);
    Provider::AddFuncImpl("RpcBindingFree", h_RpcBindingFree);
    Provider::AddFuncImpl("RpcBindingUnbind", h_RpcBindingUnbind);
    Provider::AddFuncImpl("TdiRegisterPnPHandlers", h_TdiRegisterPnPHandlers);
    Provider::AddFuncImpl("TdiDeregisterPnPHandlers", h_TdiDeregisterPnPHandlers);
    Provider::AddFuncImpl("TdiDeregisterAddressChangeHandler", h_TdiDeregisterPnPHandlers);
    RtlBitmapAvl::RegisterRtlBitmapAvlExports();
    RtlRbHash::RegisterExports();
    RtlVerCrt::RegisterExports();
    IoRemoveLockWdm::RegisterIoRemoveLockWdmExports();
    IoDriverExt::RegisterExports();
    IoDmaPoFx::RegisterExports();
    EtwTrace::RegisterEtwTraceExports();
    PcwCounters::RegisterExports();
    WppWmi::RegisterWppWmiExports();
    ExWnfFeature::RegisterExWnfFeatureExports();
    ExRundownQueue::RegisterExports();
    ExRunOnceLists::RegisterExports();
    ExPushLockExRegisterExports();
    WdfLoader::RegisterWdfExports();
    FltMgr::RegisterExports();
    FltEcpInfo::RegisterExports();
    FltPushLockName::RegisterExports();
    PsSiloPrefix::RegisterExports();
    SeSddl::RegisterExports();
    SeSecurityOps::RegisterExports();
    CmCallbackManager::RegisterExports();
    NetNdis::RegisterExports();
    NetNdisExt::RegisterExports();
    NetNmr::RegisterExports();
    NetWfpWsk::RegisterExports();
    NtRegNotify::RegisterExports();
    CiHalCounters::RegisterExports();
    KeCpuPmu::RegisterExports();
    ObSeExt::RegisterExports();
    MmExExt::RegisterExports();
    RtlGenericExt::RegisterExports();
    IoMiscExt::RegisterExports();
    IoWmiPower::RegisterExports();
    NtKtm::RegisterExports();
}

void ntoskrnl_provider::ResetProviderSubsystems() {
    {
        std::lock_guard<std::mutex> Lk(gAcpiMu);
        gAcpiCachedTables.clear();
    }
    NtRegNotify::ResetAll();
    VRegHandleManager::ResetAll();
    NtFileResetCatRootState();
    CngBcrypt::ResetAll();
    EtwTrace::ResetAll();
    PcwCounters::ResetAll();
    WppWmi::ResetAll();
    ExWnfFeature::ResetAll();
    RtlRbHash::ResetAll();
    RtlVerCrt::ResetAll();
    ExRundownQueue::ResetAll();
    ExRunOnceLists::ResetAll();
    ExSyncResetAll();
    ExCallbackResetSnapshotState();
    DbgMiscResetAll();
    WdfLoader::ResetAll();
    FltMgr::ResetAll();
    FltEcpInfo::ResetAll();
    FltPushLockName::ResetAll();
    PsSiloPrefix::ResetAll();
    SeSecurityOps::ResetAll();
    CiHalCounters::ResetAll();
    KeCpuPmu::ResetAll();
    ObSeExt::ResetAll();
    MmExExt::ResetAll();
    RtlGenericExt::ResetAll();
    IoMiscExt::ResetAll();
    IoWmiPower::ResetAll();
    NtKtm::ResetAll();
    IoRemoveLockWdm::ResetAll();
    IoDriverExt::ResetAll();
    IoDmaPoFx::ResetAll();
    NetNdis::ResetAll();
    NetNdisExt::ResetAll();
    NetNmr::ResetAll();
    NetWfpWsk::ResetAll();
}
