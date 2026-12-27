#include "core/diagnostics/diag_center.h"
#include "core/exec/unicorn_engine.h"
#include "core/exec/unicorn_engine_internal.h"
#include "core/memory/unicorn_memory.h"
#include "core/exception/seh_dispatch.h"
#include <Logger/Logger.h>
#include <cstdio>
#include <cstring>
#include <intrin.h>

namespace {
thread_local char tDiagFmtBuf[512] = {};
} // namespace

DiagCenter& DiagCenter::Instance() {
    static DiagCenter Inst;
    return Inst;
}

DiagCenter::DiagCenter()
    : mSeq(0)
    , mEnabled(false)
    , mSehRingIdx(0), mSehCount(0)
    , mMemProbeRingIdx(0), mMemProbeCount(0)
    , mPeProbeRingIdx(0), mPeProbeCount(0)
    , mStackRejectIdx(0), mStackRejectCount(0)
    , mStackAcceptIdx(0), mStackAcceptCount(0)
    , mHvspRingIdx(0), mHvspCount(0)
    , mKusdRingIdx(0), mKusdCount(0)
    , mBootEnvIdx(0), mBootEnvCount(0)
    , mCiRingIdx(0), mCiCount(0)
    , mFwRingIdx(0), mFwCount(0)
    , mCpuidRingIdx(0), mCpuidCount(0)
    , mModQueryIdx(0), mModQueryCount(0)
    , mDrvSelfIdx(0), mDrvSelfCount(0)
    , mNtosRingIdx(0), mNtosCount(0)
    , mUnmappedIdx(0), mUnmappedCount(0)
    , mConsistencyIdx(0), mConsistencyCount(0)
{
}

DiagCenter::~DiagCenter() {}

void DiagCenter::Initialize() {
    std::lock_guard<std::mutex> G(mLock);
    mSeq.store(0, std::memory_order_relaxed);
    mSehRingIdx = 0; mSehCount = 0;
    mMemProbeRingIdx = 0; mMemProbeCount = 0;
    mPeProbeRingIdx = 0; mPeProbeCount = 0;
    mStackRejectIdx = 0; mStackRejectCount = 0;
    mStackAcceptIdx = 0; mStackAcceptCount = 0;
    mHvspRingIdx = 0; mHvspCount = 0;
    mKusdRingIdx = 0; mKusdCount = 0;
    mBootEnvIdx = 0; mBootEnvCount = 0;
    mCiRingIdx = 0; mCiCount = 0;
    mFwRingIdx = 0; mFwCount = 0;
    mCpuidRingIdx = 0; mCpuidCount = 0;
    mModQueryIdx = 0; mModQueryCount = 0;
    mDrvSelfIdx = 0; mDrvSelfCount = 0;
    mNtosRingIdx = 0; mNtosCount = 0;
    mUnmappedIdx = 0; mUnmappedCount = 0;
    mConsistencyIdx = 0; mConsistencyCount = 0;
    mEnabled.store(true, std::memory_order_release);
    Logger::Log("{GRN}DiagCenter initialized{RESET}\n");
}

void DiagCenter::Shutdown() {
    mEnabled.store(false, std::memory_order_release);
    uint64_t Seq = 0;
    uint32_t Seh = 0, MemProbe = 0, PeProbe = 0, StackRej = 0, StackAcc = 0;
    uint32_t Hvsp = 0, Kusd = 0, BootEnv = 0, Ci = 0, Fw = 0, Cpuid = 0;
    uint32_t ModQ = 0, DrvSelf = 0, Ntos = 0, Unmapped = 0, Consistency = 0;
    {
        std::lock_guard<std::mutex> G(mLock);
        Seq = mSeq.load(std::memory_order_acquire);
        Seh = mSehCount;
        MemProbe = mMemProbeCount;
        PeProbe = mPeProbeCount;
        StackRej = mStackRejectCount;
        StackAcc = mStackAcceptCount;
        Hvsp = mHvspCount;
        Kusd = mKusdCount;
        BootEnv = mBootEnvCount;
        Ci = mCiCount;
        Fw = mFwCount;
        Cpuid = mCpuidCount;
        ModQ = mModQueryCount;
        DrvSelf = mDrvSelfCount;
        Ntos = mNtosCount;
        Unmapped = mUnmappedCount;
        Consistency = mConsistencyCount;
    }
    Logger::Log(
        "{CYN}[DIAG SUMMARY] seq=%llu seh=%u memprobe=%u peprobe=%u stack_reject=%u stack_accept=%u "
        "hvsp=%u kusd=%u bootenv=%u ci=%u fw=%u cpuid=%u modquery=%u drvself=%u ntos=%u unmapped=%u consistency=%u{RESET}\n",
        (unsigned long long)Seq, Seh, MemProbe, PeProbe, StackRej, StackAcc,
        Hvsp, Kusd, BootEnv, Ci, Fw, Cpuid, ModQ, DrvSelf, Ntos, Unmapped, Consistency);
    if (Consistency > 0) {
        DumpConsistencyReport();
    }
    Logger::Log("{CYN}DiagCenter shut down (total seq=%llu){RESET}\n", (unsigned long long)Seq);
}

uint64_t DiagCenter::NextSeq() {
    return mSeq.fetch_add(1, std::memory_order_relaxed) + 1ULL;
}

bool DiagCenter::IsEnabled() const {
    return mEnabled.load(std::memory_order_acquire);
}

void DiagCenter::RecordSeh(const SehEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mSehRingIdx % SEH_RING_SIZE;
    mSehRing[Idx] = E;
    mSehRingIdx++;
    mSehCount++;
}

void DiagCenter::RecordMemProbe(const MemProbeEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mMemProbeRingIdx % MEMPROBE_RING_SIZE;
    mMemProbeRing[Idx] = E;
    mMemProbeRingIdx++;
    mMemProbeCount++;
}

void DiagCenter::RecordPeProbe(const PeProbeEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mPeProbeRingIdx % PEPROBE_RING_SIZE;
    mPeProbeRing[Idx] = E;
    mPeProbeRingIdx++;
    mPeProbeCount++;
}

void DiagCenter::RecordStackReject(const StackRejectEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mStackRejectIdx % STACK_REJECT_RING_SIZE;
    mStackRejectRing[Idx] = E;
    mStackRejectIdx++;
    mStackRejectCount++;
}

void DiagCenter::RecordStackAccept(const StackAcceptEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mStackAcceptIdx % STACK_ACCEPT_RING_SIZE;
    mStackAcceptRing[Idx] = E;
    mStackAcceptIdx++;
    mStackAcceptCount++;
}

void DiagCenter::RecordHvspRead(const HvspReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mHvspRingIdx % HVSP_RING_SIZE;
    mHvspRing[Idx] = E;
    mHvspRingIdx++;
    mHvspCount++;
}

void DiagCenter::RecordKusdRead(const KusdReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mKusdRingIdx % KUSD_RING_SIZE;
    mKusdRing[Idx] = E;
    mKusdRingIdx++;
    mKusdCount++;
}

void DiagCenter::RecordBootEnvRead(const BootEnvReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mBootEnvIdx % BOOTENV_RING_SIZE;
    mBootEnvRing[Idx] = E;
    mBootEnvIdx++;
    mBootEnvCount++;
}

void DiagCenter::RecordCiRead(const CiReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mCiRingIdx % CI_RING_SIZE;
    mCiRing[Idx] = E;
    mCiRingIdx++;
    mCiCount++;
}

void DiagCenter::RecordFirmwareQuery(const FirmwareQueryEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mFwRingIdx % FW_RING_SIZE;
    mFwRing[Idx] = E;
    mFwRingIdx++;
    mFwCount++;
}

void DiagCenter::RecordCpuid(const CpuidEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mCpuidRingIdx % CPUID_RING_SIZE;
    mCpuidRing[Idx] = E;
    mCpuidRingIdx++;
    mCpuidCount++;
}

void DiagCenter::RecordModuleQuery(const ModuleQueryEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mModQueryIdx % MODULE_QUERY_RING_SIZE;
    mModQueryRing[Idx] = E;
    mModQueryIdx++;
    mModQueryCount++;
}

void DiagCenter::RecordDrvSelfRead(const DrvSelfReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mDrvSelfIdx % DRV_SELF_RING_SIZE;
    mDrvSelfRing[Idx] = E;
    mDrvSelfIdx++;
    mDrvSelfCount++;
}

void DiagCenter::RecordNtosRead(const NtosReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mNtosRingIdx % NTOS_RING_SIZE;
    mNtosRing[Idx] = E;
    mNtosRingIdx++;
    mNtosCount++;
}

void DiagCenter::RecordUnmappedRead(const UnmappedReadEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mUnmappedIdx % UNMAPPED_RING_SIZE;
    mUnmappedRing[Idx] = E;
    mUnmappedIdx++;
    mUnmappedCount++;
}

void DiagCenter::RecordConsistency(const ConsistencyEvent& E) {
    std::lock_guard<std::mutex> G(mLock);
    uint32_t Idx = mConsistencyIdx % CONSISTENCY_RING_SIZE;
    mConsistencyRing[Idx] = E;
    mConsistencyIdx++;
    mConsistencyCount++;
}

static const char* AccessTypeName(DiagAccessType T) {
    switch (T) {
    case ACCESS_READ: return "READ";
    case ACCESS_WRITE: return "WRITE";
    case ACCESS_EXECUTE: return "EXEC";
    case ACCESS_API: return "API";
    case ACCESS_EXCEPTION: return "EXCEPT";
    case ACCESS_UNKNOWN: return "???";
    default: return "???";
    }
}

static const char* RejectReasonStr(DiagRejectReason R) {
    switch (R) {
    case REJECT_KUSER_SHARED_DATA: return "KUSER_SHARED_DATA";
    case REJECT_HYPERVISOR_SHARED_PAGE: return "HV_SHARED_PAGE";
    case REJECT_POOL: return "POOL";
    case REJECT_STACK: return "STACK";
    case REJECT_SENTINEL: return "SENTINEL";
    case REJECT_STRING_LIKE: return "STRING_LIKE";
    case REJECT_UNMAPPED: return "UNMAPPED";
    case REJECT_NON_CANONICAL: return "NON_CANONICAL";
    case REJECT_NO_MODULE: return "NO_MODULE";
    case REJECT_NON_EXEC_SECTION: return "NON_EXEC_SECTION";
    case REJECT_UNLIKELY_CODE: return "UNLIKELY_CODE";
    case REJECT_FAR_FROM_MODULES: return "FAR_FROM_MODULES";
    case REJECT_SMALL_INT: return "SMALL_INT";
    case REJECT_OK: return "OK";
    default: return "???";
    }
}

static const char* ProbeTypeName(DiagProbeType T) {
    switch (T) {
    case PROBE_MZ: return "MZ";
    case PROBE_E_LFANEW: return "e_lfanew";
    case PROBE_PE_SIGNATURE: return "PE_SIG";
    case PROBE_SECTION_TABLE: return "SECTION_TBL";
    case PROBE_EXPORT_DIR: return "EXPORT_DIR";
    case PROBE_IMPORT_DIR: return "IMPORT_DIR";
    case PROBE_RSRC_DIR: return "RSRC_DIR";
    case PROBE_RELOC_DIR: return "RELOC_DIR";
    case PROBE_TLS_DIR: return "TLS_DIR";
    case PROBE_SIZE_OF_IMAGE: return "SIZE_OF_IMAGE";
    case PROBE_ADDRESS_OF_ENTRY_POINT: return "ENTRY_POINT";
    case PROBE_DOS_HEADER_SCAN: return "DOS_HDR_SCAN";
    case PROBE_UNKNOWN: return "???";
    default: return "???";
    }
}

static const char* SourceProvName(DiagSourceProv P) {
    switch (P) {
    case SRC_SYS_MODULE_INFO: return "SYS_MODULE_INFO";
    case SRC_PS_LOADED_MODULE_LIST: return "PS_LOADED_MODULE_LIST";
    case SRC_STACK: return "STACK";
    case SRC_DRIVER_OBJECT: return "DRIVER_OBJECT";
    case SRC_PHYSICAL_MAPPING: return "PHYSICAL_MAPPING";
    case SRC_SCAN_RANGE: return "SCAN_RANGE";
    case SRC_HARDCODE: return "HARDCODE";
    case SRC_REGISTRY: return "REGISTRY";
    case SRC_BCD: return "BCD";
    case SRC_UNKNOWN: return "???";
    default: return "???";
    }
}

static const char* SeverityName(DiagSeverity S) {
    switch (S) {
    case SEV_INFO: return "INFO";
    case SEV_WARN: return "WARN";
    case SEV_ERROR: return "ERROR";
    default: return "???";
    }
}

static const char* CpuidLeafName(uint32_t Leaf) {
    if (Leaf == 0x00000000) return "MaxStdLeaf+Vendor";
    if (Leaf == 0x00000001) return "FeatureBits";
    if (Leaf == 0x00000002) return "CacheTlb";
    if (Leaf == 0x00000004) return "DeterministicCache";
    if (Leaf == 0x00000007) return "ExtendedFeatures";
    if (Leaf == 0x0000000B) return "Topology";
    if (Leaf == 0x0000000D) return "XSave";
    if (Leaf == 0x0000000F) return "RDTMonitoring";
    if (Leaf == 0x00000010) return "RDTAllocation";
    if (Leaf == 0x00000015) return "TSCCoreFreq";
    if (Leaf == 0x80000000) return "MaxExtLeaf";
    if (Leaf == 0x80000001) return "ExtFeatures";
    if (Leaf == 0x80000002) return "ProcessorName1";
    if (Leaf == 0x80000003) return "ProcessorName2";
    if (Leaf == 0x80000004) return "ProcessorName3";
    if (Leaf == 0x80000006) return "CacheL2";
    if (Leaf == 0x80000008) return "PhysAddrSize";
    if (Leaf == 0x40000000) return "HV_MaxLeaf+Vendor";
    if (Leaf == 0x40000001) return "HV_Interface";
    if (Leaf == 0x40000002) return "HV_Version";
    if (Leaf == 0x40000003) return "HV_Features";
    if (Leaf == 0x40000004) return "HV_Recommendations";
    if (Leaf == 0x40000005) return "HV_Limits";
    if (Leaf == 0x40000006) return "HV_ImplLimits";
    if (Leaf >= 0x40000000 && Leaf <= 0x400000FF) return "HV_Leaf";
    return "Unknown";
}

void DiagCenter::DumpSehEvents() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{MAG}=== SEH Events (%u total, ring %u) ==={RESET}\n", mSehCount, mSehRingIdx);
    uint32_t Count = (mSehCount < SEH_RING_SIZE) ? mSehCount : SEH_RING_SIZE;
    uint32_t Start = (mSehCount < SEH_RING_SIZE) ? 0 : (mSehRingIdx % SEH_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % SEH_RING_SIZE;
        auto& E = mSehRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx mod=%s+0x%x code=0x%08x fault=0x%llx handler=0x%llx disp=%u\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            E.ModuleName, E.Base.ModuleRva, E.ExceptionCode,
            (unsigned long long)E.FaultAddress, (unsigned long long)E.HandlerRip, E.Disposition);
        Logger::Log("         first=%u resume=0x%llx stack=0x%llx hints=0x%02x\n",
            E.FirstChance, (unsigned long long)E.ResumeRip, (unsigned long long)E.StackSlot, E.Hints);
        Logger::Log("         AX=%016llx BX=%016llx CX=%016llx DX=%016llx\n",
            (unsigned long long)E.GprAX, (unsigned long long)E.GprBX,
            (unsigned long long)E.GprCX, (unsigned long long)E.GprDX);
        Logger::Log("         SI=%016llx DI=%016llx SP=%016llx BP=%016llx\n",
            (unsigned long long)E.GprSI, (unsigned long long)E.GprDI,
            (unsigned long long)E.GprSP, (unsigned long long)E.GprBP);
        Logger::Log("         R8=%016llx R9=%016llx R10=%016llx R11=%016llx\n",
            (unsigned long long)E.GprR8, (unsigned long long)E.GprR9,
            (unsigned long long)E.GprR10, (unsigned long long)E.GprR11);
        Logger::Log("         R12=%016llx R13=%016llx R14=%016llx R15=%016llx\n",
            (unsigned long long)E.GprR12, (unsigned long long)E.GprR13,
            (unsigned long long)E.GprR14, (unsigned long long)E.GprR15);
        Logger::Log("         eflags=0x%08x reason=%s\n", E.Eflags, E.Reason);
    }
}

void DiagCenter::DumpStackRejectEvents() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{YEL}=== Stack Reject Events (%u total) ==={RESET}\n", mStackRejectCount);
    uint32_t Count = (mStackRejectCount < STACK_REJECT_RING_SIZE) ? mStackRejectCount : STACK_REJECT_RING_SIZE;
    uint32_t Start = (mStackRejectCount < STACK_REJECT_RING_SIZE) ? 0 : (mStackRejectIdx % STACK_REJECT_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % STACK_REJECT_RING_SIZE;
        auto& E = mStackRejectRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu val=0x%llx stack=0x%llx rip=0x%llx (%s+0x%x) reason=%s (%s)\n",
            I, (unsigned long long)E.Sequence, (unsigned long long)E.Value,
            (unsigned long long)E.StackSlot, (unsigned long long)E.Rip,
            E.ModuleName, E.ModuleRva, RejectReasonStr(E.Reason), E.ReasonStr);
    }
}

void DiagCenter::DumpStackAcceptEvents() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{GRN}=== Stack Accept Events (%u total) ==={RESET}\n", mStackAcceptCount);
    uint32_t Count = (mStackAcceptCount < STACK_ACCEPT_RING_SIZE) ? mStackAcceptCount : STACK_ACCEPT_RING_SIZE;
    uint32_t Start = (mStackAcceptCount < STACK_ACCEPT_RING_SIZE) ? 0 : (mStackAcceptIdx % STACK_ACCEPT_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % STACK_ACCEPT_RING_SIZE;
        auto& E = mStackAcceptRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu val=0x%llx stack=0x%llx rip=0x%llx (%s+0x%x) section=%s conf=%u\n",
            I, (unsigned long long)E.Sequence, (unsigned long long)E.Value,
            (unsigned long long)E.StackSlot, (unsigned long long)E.Rip,
            E.ModuleName, E.ModuleRva, E.Section, E.Confidence);
    }
}

void DiagCenter::DumpHvspReads() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== HV Shared Page Reads (%u total) ==={RESET}\n", mHvspCount);
    uint32_t Count = (mHvspCount < HVSP_RING_SIZE) ? mHvspCount : HVSP_RING_SIZE;
    uint32_t Start = (mHvspCount < HVSP_RING_SIZE) ? 0 : (mHvspRingIdx % HVSP_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % HVSP_RING_SIZE;
        auto& E = mHvspRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx addr=0x%llx off=0x%x sz=%u val=0x%llx field=%s dyn=%u\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.Address, E.Offset, E.Size,
            (unsigned long long)E.Value, E.FieldName, E.DynamicUpdate);
    }
}

void DiagCenter::DumpBootEnvReads() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== Boot Env Reads (%u total) ==={RESET}\n", mBootEnvCount);
    uint32_t Count = (mBootEnvCount < BOOTENV_RING_SIZE) ? mBootEnvCount : BOOTENV_RING_SIZE;
    uint32_t Start = (mBootEnvCount < BOOTENV_RING_SIZE) ? 0 : (mBootEnvIdx % BOOTENV_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % BOOTENV_RING_SIZE;
        auto& E = mBootEnvRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx len=%u status=0x%x fwtype=%u bootflags=0x%llx\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.BufferAddr, E.BufferLen, E.Status,
            E.FirmwareType, (unsigned long long)E.BootFlags);
    }
}

void DiagCenter::DumpCiReads() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== Code Integrity Reads (%u total) ==={RESET}\n", mCiCount);
    uint32_t Count = (mCiCount < CI_RING_SIZE) ? mCiCount : CI_RING_SIZE;
    uint32_t Start = (mCiCount < CI_RING_SIZE) ? 0 : (mCiRingIdx % CI_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % CI_RING_SIZE;
        auto& E = mCiRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx len=%u status=0x%x opts=0x%x hvci=0x%x ver=0x%llx\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.BufferAddr, E.BufferLen, E.Status,
            E.Options, E.HVCIOptions, (unsigned long long)E.Version);
    }
}

void DiagCenter::DumpFirmwareQueries() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== Firmware Queries (%u total) ==={RESET}\n", mFwCount);
    uint32_t Count = (mFwCount < FW_RING_SIZE) ? mFwCount : FW_RING_SIZE;
    uint32_t Start = (mFwCount < FW_RING_SIZE) ? 0 : (mFwRingIdx % FW_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % FW_RING_SIZE;
        auto& E = mFwRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx inlen=%u outlen=%u status=0x%x prov=%s action=%u tbl=%u inst=%llu fake=%u\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.BufferAddr, E.InputLen, E.OutputLen,
            E.Status, E.ProviderName, E.Action, E.TableId,
            (unsigned long long)E.Instance, E.IsFake);
        Logger::Log("         first32=[%02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x %02x%02x%02x%02x ...]\n",
            E.First32Bytes[0], E.First32Bytes[1], E.First32Bytes[2], E.First32Bytes[3],
            E.First32Bytes[4], E.First32Bytes[5], E.First32Bytes[6], E.First32Bytes[7],
            E.First32Bytes[8], E.First32Bytes[9], E.First32Bytes[10], E.First32Bytes[11],
            E.First32Bytes[12], E.First32Bytes[13], E.First32Bytes[14], E.First32Bytes[15]);
    }
}

void DiagCenter::DumpCpuidEvents() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== CPUID Events (%u total) ==={RESET}\n", mCpuidCount);
    uint32_t Count = (mCpuidCount < CPUID_RING_SIZE) ? mCpuidCount : CPUID_RING_SIZE;
    uint32_t Start = (mCpuidCount < CPUID_RING_SIZE) ? 0 : (mCpuidRingIdx % CPUID_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % CPUID_RING_SIZE;
        auto& E = mCpuidRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx leaf=0x%08x sub=0x%x (%s) hv=%u selfmod=%u\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            E.Leaf, E.SubLeaf, E.LeafName, E.HypervisorPresent, E.SelfModify);
        Logger::Log("         pre:  AX=%08x BX=%08x CX=%08x DX=%08x\n",
            E.PreEax, E.PreEbx, E.PreEcx, E.PreEdx);
        Logger::Log("         post: AX=%08x BX=%08x CX=%08x DX=%08x\n",
            E.PostEax, E.PostEbx, E.PostEcx, E.PostEdx);
        Logger::Log("         changed: [%d,%d,%d,%d] vendor=%s\n",
            E.ChangedBits[0], E.ChangedBits[1], E.ChangedBits[2], E.ChangedBits[3],
            E.VendorStr);
    }
}

void DiagCenter::DumpModuleQueryEvents() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== Module Query Events (%u total) ==={RESET}\n", mModQueryCount);
    uint32_t Count = (mModQueryCount < MODULE_QUERY_RING_SIZE) ? mModQueryCount : MODULE_QUERY_RING_SIZE;
    uint32_t Start = (mModQueryCount < MODULE_QUERY_RING_SIZE) ? 0 : (mModQueryIdx % MODULE_QUERY_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % MODULE_QUERY_RING_SIZE;
        auto& E = mModQueryRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx buf=0x%llx len=%u reqlen=%u init=0x%x final=0x%x mods=[%u->%u] injected=%u\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.BufferAddr, E.BufferLen, E.RequiredLen,
            E.InitiaStatus, E.FinalStatus, E.ModuleCountBefore, E.ModuleCountAfter,
            E.ModuleCountInjected);
        if (E.ModuleCountInjected > 0) {
            Logger::Log("         injected: %s base=0x%llx\n",
                E.InjectedModuleName, (unsigned long long)E.InjectedModuleBase);
        }
    }
}

void DiagCenter::DumpDrvSelfReads() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== Driver Self-Reads (%u total) ==={RESET}\n", mDrvSelfCount);
    uint32_t Count = (mDrvSelfCount < DRV_SELF_RING_SIZE) ? mDrvSelfCount : DRV_SELF_RING_SIZE;
    uint32_t Start = (mDrvSelfCount < DRV_SELF_RING_SIZE) ? 0 : (mDrvSelfIdx % DRV_SELF_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % DRV_SELF_RING_SIZE;
        auto& E = mDrvSelfRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx target=0x%llx rva=0x%x sz=%u val=0x%llx section=%s hot=%u integrity=%s\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.TargetVa, E.TargetRva, E.Size,
            (unsigned long long)E.Value, E.Section, E.IsHot, E.IntegrityReason);
    }
}

void DiagCenter::DumpNtosReads() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{CYN}=== NTOSKRNL Reads (%u total) ==={RESET}\n", mNtosCount);
    uint32_t Count = (mNtosCount < NTOS_RING_SIZE) ? mNtosCount : NTOS_RING_SIZE;
    uint32_t Start = (mNtosCount < NTOS_RING_SIZE) ? 0 : (mNtosRingIdx % NTOS_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % NTOS_RING_SIZE;
        auto& E = mNtosRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx target=0x%llx rva=0x%x sz=%u val=0x%llx section=%s sym=%s patched=%u sus=%u reason=%s\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.TargetVa, E.TargetRva, E.Size,
            (unsigned long long)E.Value, E.Section, E.Symbol,
            E.IsPatched, E.Suspicious, E.SuspiciousReason);
    }
}

void DiagCenter::DumpUnmappedReads() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{RED}=== Unmapped Reads (%u total) ==={RESET}\n", mUnmappedCount);
    uint32_t Count = (mUnmappedCount < UNMAPPED_RING_SIZE) ? mUnmappedCount : UNMAPPED_RING_SIZE;
    uint32_t Start = (mUnmappedCount < UNMAPPED_RING_SIZE) ? 0 : (mUnmappedIdx % UNMAPPED_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % UNMAPPED_RING_SIZE;
        auto& E = mUnmappedRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu rip=0x%llx fault=0x%llx sz=%u cands=[4k:0x%llx+0x%x 64k:0x%llx+0x%x] hint=%s lazy=%u handler=%u region=%s\n",
            I, (unsigned long long)E.Base.Sequence, (unsigned long long)E.Base.Rip,
            (unsigned long long)E.FaultAddress, E.Size,
            (unsigned long long)E.CandidateBase4k, E.Offset4k,
            (unsigned long long)E.CandidateBase64k, E.Offset64k,
            ProbeTypeName(E.Hint), E.LazyMapped, E.HasHandler, E.RegionName);
        Logger::Log("         recent_rip=[");
        for (int J = 0; J < 8; J++) {
            if (E.RecentRipRing[J]) Logger::Log("%s0x%llx", (J > 0) ? " " : "", (unsigned long long)E.RecentRipRing[J]);
        }
        Logger::Log("] recent_evt=[");
        for (int J = 0; J < 8; J++) {
            if (E.RecentEventRing[J]) Logger::Log("%s%u", (J > 0) ? " " : "", E.RecentEventRing[J]);
        }
        Logger::Log("]\n");
    }
}

void DiagCenter::DumpConsistencyReport() {
    std::lock_guard<std::mutex> G(mLock);
    Logger::Log("{MAG}=== Consistency Report (%u total) ==={RESET}\n", mConsistencyCount);
    uint32_t Count = (mConsistencyCount < CONSISTENCY_RING_SIZE) ? mConsistencyCount : CONSISTENCY_RING_SIZE;
    uint32_t Start = (mConsistencyCount < CONSISTENCY_RING_SIZE) ? 0 : (mConsistencyIdx % CONSISTENCY_RING_SIZE);
    for (uint32_t I = 0; I < Count; I++) {
        uint32_t Idx = (Start + I) % CONSISTENCY_RING_SIZE;
        auto& E = mConsistencyRing[Idx];
        Logger::Log("  [{WHT}%04u{RESET}] seq=%llu sev=%s check=%s msg=%s\n",
            I, (unsigned long long)E.Sequence, SeverityName(E.Severity),
            E.CheckName, E.Message);
        if (E.Va1 || E.Va2) {
            Logger::Log("         va1=0x%llx rva1=0x%x va2=0x%llx rva2=0x%x\n",
                (unsigned long long)E.Va1, E.Rva1,
                (unsigned long long)E.Va2, E.Rva2);
        }
    }
}

void DiagCenter::EmitPeProbeHint(uint64_t FaultAddr, uint32_t Offset64k, char* OutBuf, size_t BufSize) {
    DiagProbeType Hint = (DiagProbeType)ComputePeProbeHint(FaultAddr);
    const char* Name = ProbeTypeName(Hint);
    snprintf(OutBuf, BufSize, "PE_PROBE[%s] off64k=0x%x", Name, Offset64k);
}

void DiagCenter::EmitRejectReason(DiagRejectReason R, char* OutBuf, size_t BufSize) {
    snprintf(OutBuf, BufSize, "%s", RejectReasonStr(R));
}

const char* DiagCenter::FormatVa(uint64_t Va) {
    snprintf(tDiagFmtBuf, sizeof(tDiagFmtBuf), "0x%016llx", (unsigned long long)Va);
    return tDiagFmtBuf;
}

const char* DiagCenter::FormatModuleRva(uint64_t Va) {
    uint64_t Base = 0;
    uint32_t Rva = 0;
    char ModName[32] = {};
    if (ResolveVaToModule(Va, Base, Rva, ModName, sizeof(ModName))) {
        snprintf(tDiagFmtBuf, sizeof(tDiagFmtBuf), "%s+0x%x", ModName, Rva);
    } else {
        snprintf(tDiagFmtBuf, sizeof(tDiagFmtBuf), "0x%016llx", (unsigned long long)Va);
    }
    return tDiagFmtBuf;
}

bool DiagCenter::IsPlausibleReturnAddress(uint64_t Va) {
    if (Va == 0 || Va == SENTINEL_RET_ADDR) return false;
    if (Va < 0xFFFFF00000000000ULL) return false;
    if (IsKuserSharedDataVa(Va)) return false;
    if (IsHypervisorSharedPageVa(Va)) return false;
    if (IsPoolVa(Va)) return false;
    if (IsStackVa(Va)) return false;
    if (IsEmulatorSentinelVa(Va)) return false;
    if (IsStringLikeData(Va)) return false;
    if (!IsCanonicalKernelVa(Va)) return false;
    if (!IsMappedExecutable(Va)) return false;
    return true;
}

bool DiagCenter::IsCanonicalKernelVa(uint64_t Va) {
    return (Va >= 0xFFFF800000000000ULL && Va <= 0xFFFFFFFFFFFFFFFFULL);
}

bool DiagCenter::IsKuserSharedDataVa(uint64_t Va) {
    return (Va >= KUSD_BASE_UC && Va < KUSD_BASE_UC + 0x1000);
}

bool DiagCenter::IsHypervisorSharedPageVa(uint64_t Va) {
    return (Va >= HYPERVISOR_SHARED_PAGE_BASE_UC && Va < HYPERVISOR_SHARED_PAGE_BASE_UC + 0x1000);
}

bool DiagCenter::IsPoolVa(uint64_t Va) {
    return (Va >= POOL_BASE_UC && Va < POOL_BASE_UC + 0x200000000ULL);
}

