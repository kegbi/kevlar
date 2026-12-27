#include "include/common.h"
#include "api/nt/nt_ktm.h"
#include "api/nt/nt_registry.h"
#include <cstdint>
#include <cstring>
#include <mutex>
#include <unordered_map>

namespace {

constexpr NTSTATUS kStatusInvalidHandle = (NTSTATUS)0xC0000008L;
constexpr NTSTATUS kStatusNoMoreEntries = (NTSTATUS)0x8000001AL;
constexpr NTSTATUS kStatusTimeout = (NTSTATUS)0x00000102L;

enum class TxState : uint32_t {
    Normal = 1,
    Indoubt = 2,
    Committed = 3,
    RolledBack = 4
};

struct KtmTmObj {
    GUID Identity{};
    bool Initialized = false;
};

struct KtmRmObj {
    GUID RmId{};
    uint64_t TmHandle = 0;
    uint64_t Callback = 0;
    uint64_t Context = 0;
};

struct KtmTxObj {
    GUID Uow{};
    uint64_t TmHandle = 0;
    TxState State = TxState::Normal;
    uint32_t Outcome = 1; // TransactionOutcomeUndetermined
};

struct KtmEnObj {
    uint64_t RmHandle = 0;
    uint64_t TxHandle = 0;
    uint64_t Key = 0;
    uint32_t State = 1;
    bool ReadOnly = false;
};

// Leaf mutex: never held across guest memory I/O or pool calls.
std::mutex gKtmMu;
uint64_t gNextHandle = 0x00007000ULL;
uint32_t gGuidSeq = 1u;
std::unordered_map<uint64_t, KtmTmObj> gTms;
std::unordered_map<uint64_t, KtmRmObj> gRms;
std::unordered_map<uint64_t, KtmTxObj> gTxs;
std::unordered_map<uint64_t, KtmEnObj> gEns;

uc_engine* CurrentUc() {
    uc_engine* Uc = UnicornThread::GetCurrentEngine();
    return Uc ? Uc : UnicornEmu::PrimaryEngine;
}

GUID MakeDeterministicGuidLocked(uint32_t Tag) {
    GUID G{};
    uint32_t Seq = gGuidSeq++;
    G.Data1 = 0x4B544D00u ^ Tag;
    G.Data2 = (uint16_t)(Seq & 0xFFFFu);
    G.Data3 = 0x4000u;
    G.Data4[0] = 0x80u;
    memcpy(&G.Data4[4], &Seq, sizeof(Seq));
    return G;
}

NTSTATUS WriteHandleOut(PHANDLE OutHandle, uint64_t HandleVal) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !OutHandle) return STATUS_INVALID_PARAMETER;
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)OutHandle, &HandleVal, sizeof(HandleVal))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- Transaction Manager ----------

NTSTATUS h_NtCreateTransactionManager(PHANDLE TmHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PUNICODE_STRING LogFileName, ULONG CreateOptions, ULONG CommitStrength) {
    (void)DesiredAccess; (void)ObjectAttributes; (void)LogFileName; (void)CreateOptions; (void)CommitStrength;
    if (!TmHandle) return STATUS_INVALID_PARAMETER;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        H = gNextHandle++;
        KtmTmObj Obj{};
        Obj.Identity = MakeDeterministicGuidLocked(0x01u);
        gTms[H] = Obj;
    }
    return WriteHandleOut(TmHandle, H);
}

NTSTATUS h_NtOpenTransactionManager(PHANDLE TmHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, PUNICODE_STRING LogFileName, LPGUID TmIdentity, ULONG OpenOptions) {
    (void)LogFileName; (void)TmIdentity; (void)OpenOptions;
    return h_NtCreateTransactionManager(TmHandle, DesiredAccess, ObjectAttributes, nullptr, 0, 0);
}

NTSTATUS h_TmInitializeTransactionManager(PVOID TransactionManager, PUNICODE_STRING LogFileName, ULONG CreateOptions, ULONG CommitStrength) {
    (void)LogFileName; (void)CreateOptions; (void)CommitStrength;
    if (!TransactionManager) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gKtmMu);
    gTms[(uint64_t)TransactionManager].Initialized = true;
    return STATUS_SUCCESS;
}

NTSTATUS h_TmRenameTransactionManager(PUNICODE_STRING LogFileName, LPGUID ExistingTmGuid) {
    (void)LogFileName; (void)ExistingTmGuid;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtRecoverTransactionManager(HANDLE TmHandle) {
    std::lock_guard<std::mutex> G(gKtmMu);
    return gTms.count((uint64_t)TmHandle) ? STATUS_SUCCESS : kStatusInvalidHandle;
}

NTSTATUS h_TmRecoverTransactionManager(PVOID TransactionManager, PLARGE_INTEGER VirtualClock) {
    (void)TransactionManager; (void)VirtualClock;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtQueryInformationTransactionManager(HANDLE TmHandle, ULONG InfoClass, PVOID InfoBuf, ULONG InfoLen, PULONG ReturnLen) {
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;
    GUID Id{};
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        auto It = gTms.find((uint64_t)TmHandle);
        if (It == gTms.end()) return kStatusInvalidHandle;
        Id = It->second.Identity;
    }
    ULONG Need = (InfoClass == 0u) ? 24u : 16u;
    if (ReturnLen) UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLen, &Need, sizeof(Need));
    if (!InfoBuf || InfoLen < Need) return STATUS_BUFFER_TOO_SMALL;
    uint8_t Buf[24] = {};
    memcpy(Buf, &Id, sizeof(Id));
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InfoBuf, Buf, Need)
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- Resource Manager ----------

NTSTATUS h_NtCreateResourceManager(PHANDLE RmHandle, ACCESS_MASK DesiredAccess, HANDLE TmHandle, LPGUID RmGuid, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG CreateOptions, PUNICODE_STRING Description) {
    (void)DesiredAccess; (void)ObjectAttributes; (void)CreateOptions; (void)Description;
    if (!RmHandle) return STATUS_INVALID_PARAMETER;
    GUID Provided{};
    bool HasGuid = false;
    if (RmGuid) {
        if (uc_engine* Uc = CurrentUc())
            HasGuid = UnicornMem::ReadGuestBytes(Uc, (uint64_t)RmGuid, &Provided, sizeof(Provided));
    }
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        H = gNextHandle++;
        KtmRmObj Obj{};
        Obj.RmId = HasGuid ? Provided : MakeDeterministicGuidLocked(0x02u);
        Obj.TmHandle = (uint64_t)TmHandle;
        gRms[H] = Obj;
    }
    return WriteHandleOut(RmHandle, H);
}

NTSTATUS h_NtOpenResourceManager(PHANDLE RmHandle, ACCESS_MASK DesiredAccess, HANDLE TmHandle, LPGUID RmGuid, OBJECT_ATTRIBUTES* ObjectAttributes) {
    return h_NtCreateResourceManager(RmHandle, DesiredAccess, TmHandle, RmGuid, ObjectAttributes, 0, nullptr);
}

NTSTATUS h_NtRecoverResourceManager(HANDLE RmHandle) {
    std::lock_guard<std::mutex> G(gKtmMu);
    return gRms.count((uint64_t)RmHandle) ? STATUS_SUCCESS : kStatusInvalidHandle;
}

NTSTATUS h_TmRecoverResourceManager(PVOID ResourceManager) {
    (void)ResourceManager;
    return STATUS_SUCCESS;
}

NTSTATUS h_TmEnableCallbacks(PVOID ResourceManager, PVOID CallbackRoutine, PVOID RMKey) {
    if (!ResourceManager) return STATUS_INVALID_PARAMETER;
    std::lock_guard<std::mutex> G(gKtmMu);
    auto& Rm = gRms[(uint64_t)ResourceManager];
    Rm.Callback = (uint64_t)CallbackRoutine;
    Rm.Context = (uint64_t)RMKey;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtGetNotificationResourceManager(HANDLE RmHandle, PVOID Notification, ULONG NotificationLength, PLARGE_INTEGER Timeout, PULONG ReturnLength, ULONG Asynchronous, ULONG_PTR AsynchronousContext) {
    (void)Notification; (void)NotificationLength; (void)Timeout; (void)Asynchronous; (void)AsynchronousContext;
    uc_engine* Uc = CurrentUc();
    if (ReturnLength && Uc) { ULONG Z = 0; UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLength, &Z, sizeof(Z)); }
    std::lock_guard<std::mutex> G(gKtmMu);
    if (!gRms.count((uint64_t)RmHandle)) return kStatusInvalidHandle;
    return kStatusTimeout;
}

NTSTATUS h_NtQueryInformationResourceManager(HANDLE RmHandle, ULONG InfoClass, PVOID InfoBuf, ULONG InfoLen, PULONG ReturnLen) {
    (void)InfoClass;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;
    GUID Id{};
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        auto It = gRms.find((uint64_t)RmHandle);
        if (It == gRms.end()) return kStatusInvalidHandle;
        Id = It->second.RmId;
    }
    ULONG Need = 24u;
    if (ReturnLen) UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLen, &Need, sizeof(Need));
    if (!InfoBuf || InfoLen < Need) return STATUS_BUFFER_TOO_SMALL;
    uint8_t Buf[24] = {};
    memcpy(Buf, &Id, sizeof(Id));
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InfoBuf, Buf, Need)
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

// ---------- Transaction ----------

NTSTATUS h_NtCreateTransaction(PHANDLE TransactionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, LPGUID Uow, HANDLE TmHandle, ULONG CreateOptions, ULONG IsolationLevel, ULONG IsolationFlags, PLARGE_INTEGER Timeout, PUNICODE_STRING Description) {
    (void)DesiredAccess; (void)ObjectAttributes; (void)CreateOptions; (void)IsolationLevel; (void)IsolationFlags; (void)Timeout; (void)Description;
    if (!TransactionHandle) return STATUS_INVALID_PARAMETER;
    GUID Provided{};
    bool HasUow = false;
    if (Uow) {
        if (uc_engine* Uc = CurrentUc())
            HasUow = UnicornMem::ReadGuestBytes(Uc, (uint64_t)Uow, &Provided, sizeof(Provided));
    }
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        H = gNextHandle++;
        KtmTxObj Obj{};
        Obj.Uow = HasUow ? Provided : MakeDeterministicGuidLocked(0x03u);
        Obj.TmHandle = (uint64_t)TmHandle;
        Obj.State = TxState::Normal;
        Obj.Outcome = 1u;
        gTxs[H] = Obj;
    }
    return WriteHandleOut(TransactionHandle, H);
}

NTSTATUS h_NtOpenTransaction(PHANDLE TransactionHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, LPGUID Uow, HANDLE TmHandle) {
    return h_NtCreateTransaction(TransactionHandle, DesiredAccess, ObjectAttributes, Uow, TmHandle, 0, 0, 0, nullptr, nullptr);
}

NTSTATUS h_NtCommitTransaction(HANDLE TransactionHandle, BOOLEAN Wait) {
    (void)Wait;
    std::lock_guard<std::mutex> G(gKtmMu);
    auto It = gTxs.find((uint64_t)TransactionHandle);
    if (It == gTxs.end()) return kStatusInvalidHandle;
    It->second.State = TxState::Committed;
    It->second.Outcome = 2u; // TransactionOutcomeCommitted
    return STATUS_SUCCESS;
}

NTSTATUS h_NtRollbackTransaction(HANDLE TransactionHandle, BOOLEAN Wait) {
    (void)Wait;
    std::lock_guard<std::mutex> G(gKtmMu);
    auto It = gTxs.find((uint64_t)TransactionHandle);
    if (It == gTxs.end()) return kStatusInvalidHandle;
    It->second.State = TxState::RolledBack;
    It->second.Outcome = 3u; // TransactionOutcomeAborted
    return STATUS_SUCCESS;
}

NTSTATUS h_TmCommitTransaction(PVOID Transaction, BOOLEAN Wait) {
    return h_NtCommitTransaction((HANDLE)Transaction, Wait);
}

NTSTATUS h_TmRollbackTransaction(PVOID Transaction, BOOLEAN Wait) {
    return h_NtRollbackTransaction((HANDLE)Transaction, Wait);
}

VOID h_TmGetTransactionId(PVOID Transaction, LPGUID TransactionId) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !TransactionId) return;
    GUID G{};
    {
        std::lock_guard<std::mutex> Lk(gKtmMu);
        auto It = gTxs.find((uint64_t)Transaction);
        if (It != gTxs.end()) G = It->second.Uow;
    }
    UnicornMem::WriteGuestBytes(Uc, (uint64_t)TransactionId, &G, sizeof(G));
}

BOOLEAN h_TmIsTransactionActive(PVOID Transaction) {
    std::lock_guard<std::mutex> G(gKtmMu);
    auto It = gTxs.find((uint64_t)Transaction);
    if (It == gTxs.end()) return FALSE;
    return (It->second.State == TxState::Normal || It->second.State == TxState::Indoubt) ? TRUE : FALSE;
}

NTSTATUS h_NtQueryInformationTransaction(HANDLE TransactionHandle, ULONG InfoClass, PVOID InfoBuf, ULONG InfoLen, PULONG ReturnLen) {
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;
    KtmTxObj Obj{};
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        auto It = gTxs.find((uint64_t)TransactionHandle);
        if (It == gTxs.end()) return kStatusInvalidHandle;
        Obj = It->second;
    }
    if (InfoClass == 0u) { // TransactionBasicInformation: GUID(16) + State(4) + Outcome(4) = 24
        ULONG Need = 24u;
        if (ReturnLen) UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLen, &Need, sizeof(Need));
        if (!InfoBuf || InfoLen < Need) return STATUS_BUFFER_TOO_SMALL;
        uint8_t Buf[24] = {};
        memcpy(Buf + 0, &Obj.Uow, sizeof(Obj.Uow));
        uint32_t St = (uint32_t)Obj.State;
        memcpy(Buf + 16, &St, 4);
        memcpy(Buf + 20, &Obj.Outcome, 4);
        return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InfoBuf, Buf, Need)
            ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
    }
    ULONG Need = 16u;
    if (ReturnLen) UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLen, &Need, sizeof(Need));
    if (!InfoBuf || InfoLen < Need) return STATUS_BUFFER_TOO_SMALL;
    uint8_t Zero[16] = {};
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InfoBuf, Zero, Need)
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_NtSetInformationTransaction(HANDLE TransactionHandle, ULONG InfoClass, PVOID InfoBuf, ULONG InfoLen) {
    (void)InfoClass; (void)InfoBuf; (void)InfoLen;
    std::lock_guard<std::mutex> G(gKtmMu);
    return gTxs.count((uint64_t)TransactionHandle) ? STATUS_SUCCESS : kStatusInvalidHandle;
}

NTSTATUS h_NtEnumerateTransactionObject(HANDLE RootObjectHandle, ULONG QueryType, PVOID ObjectInfo, ULONG ObjectInfoLength, PULONG ReturnLength) {
    (void)RootObjectHandle; (void)QueryType; (void)ObjectInfo; (void)ObjectInfoLength;
    uc_engine* Uc = CurrentUc();
    if (ReturnLength && Uc) { ULONG Z = 0; UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLength, &Z, sizeof(Z)); }
    return kStatusNoMoreEntries;
}

// ---------- Enlistment ----------

NTSTATUS h_NtCreateEnlistment(PHANDLE EnHandle, ACCESS_MASK DesiredAccess, HANDLE RmHandle, HANDLE TxHandle, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG CreateOptions, ULONG NotificationMask, PVOID EnlistmentKey) {
    (void)DesiredAccess; (void)ObjectAttributes; (void)CreateOptions; (void)NotificationMask;
    if (!EnHandle) return STATUS_INVALID_PARAMETER;
    uint64_t H = 0;
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        H = gNextHandle++;
        KtmEnObj Obj{};
        Obj.RmHandle = (uint64_t)RmHandle;
        Obj.TxHandle = (uint64_t)TxHandle;
        Obj.Key = (uint64_t)EnlistmentKey;
        gEns[H] = Obj;
    }
    return WriteHandleOut(EnHandle, H);
}

NTSTATUS h_NtOpenEnlistment(PHANDLE EnHandle, ACCESS_MASK DesiredAccess, HANDLE RmHandle, LPGUID EnlistmentGuid, OBJECT_ATTRIBUTES* ObjectAttributes) {
    (void)EnlistmentGuid;
    return h_NtCreateEnlistment(EnHandle, DesiredAccess, RmHandle, nullptr, ObjectAttributes, 0, 0, nullptr);
}

NTSTATUS h_TmCreateEnlistment(PHANDLE EnHandle, ULONG DesiredAccess, ULONG CreateOptions, OBJECT_ATTRIBUTES* ObjectAttributes, PVOID ResourceManager, PVOID Transaction, ULONG NotificationMask, ULONG CommitStrength, PVOID EnlistmentKey) {
    (void)CommitStrength;
    return h_NtCreateEnlistment(EnHandle, DesiredAccess, (HANDLE)ResourceManager, (HANDLE)Transaction, ObjectAttributes, CreateOptions, NotificationMask, EnlistmentKey);
}

NTSTATUS h_NtQueryInformationEnlistment(HANDLE EnHandle, ULONG InfoClass, PVOID InfoBuf, ULONG InfoLen, PULONG ReturnLen) {
    (void)InfoClass;
    uc_engine* Uc = CurrentUc();
    if (!Uc) return STATUS_UNSUCCESSFUL;
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        if (!gEns.count((uint64_t)EnHandle)) return kStatusInvalidHandle;
    }
    ULONG Need = 48u;
    if (ReturnLen) UnicornMem::WriteGuestBytes(Uc, (uint64_t)ReturnLen, &Need, sizeof(Need));
    if (!InfoBuf || InfoLen < Need) return STATUS_BUFFER_TOO_SMALL;
    uint8_t Buf[48] = {};
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)InfoBuf, Buf, Need)
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

NTSTATUS h_NtSetInformationEnlistment(HANDLE EnHandle, ULONG InfoClass, PVOID InfoBuf, ULONG InfoLen) {
    (void)InfoClass; (void)InfoBuf; (void)InfoLen;
    std::lock_guard<std::mutex> G(gKtmMu);
    return gEns.count((uint64_t)EnHandle) ? STATUS_SUCCESS : kStatusInvalidHandle;
}

NTSTATUS h_TmReferenceEnlistmentKey(PVOID Enlistment, PVOID* Key) {
    uc_engine* Uc = CurrentUc();
    if (!Uc || !Enlistment || !Key) return STATUS_INVALID_PARAMETER;
    uint64_t K = 0;
    {
        std::lock_guard<std::mutex> G(gKtmMu);
        auto It = gEns.find((uint64_t)Enlistment);
        if (It == gEns.end()) return kStatusInvalidHandle;
        K = It->second.Key;
    }
    return UnicornMem::WriteGuestBytes(Uc, (uint64_t)Key, &K, sizeof(K))
        ? STATUS_SUCCESS : STATUS_INVALID_PARAMETER;
}

void h_TmDereferenceEnlistmentKey(PVOID Enlistment, PVOID Key) {
    (void)Enlistment; (void)Key;
}

NTSTATUS h_NtEnlistmentNoOp(HANDLE EnHandle, PLARGE_INTEGER TmVirtualClock) {
    (void)TmVirtualClock;
    std::lock_guard<std::mutex> G(gKtmMu);
    return gEns.count((uint64_t)EnHandle) ? STATUS_SUCCESS : STATUS_SUCCESS;
}

NTSTATUS h_TmEnlistmentNoOp(PVOID Enlistment, PLARGE_INTEGER TmVirtualClock) {
    (void)Enlistment; (void)TmVirtualClock;
    return STATUS_SUCCESS;
}

NTSTATUS h_NtReadOnlyEnlistment(HANDLE EnHandle, PLARGE_INTEGER TmVirtualClock) {
    (void)TmVirtualClock;
    std::lock_guard<std::mutex> G(gKtmMu);
    auto It = gEns.find((uint64_t)EnHandle);
    if (It != gEns.end()) It->second.ReadOnly = true;
    return STATUS_SUCCESS;
}

// ---------- Transacted Registry Keys (delegate to existing VReg handlers) ----------

NTSTATUS h_ZwCreateKeyTransacted(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG TitleIndex, PUNICODE_STRING Class, ULONG CreateOptions, HANDLE TransactionHandle, PULONG Disposition) {
    (void)TransactionHandle;
    return h_ZwCreateKey(KeyHandle, DesiredAccess, ObjectAttributes, TitleIndex, Class, CreateOptions, Disposition);
}

NTSTATUS h_ZwOpenKeyTransacted(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, HANDLE TransactionHandle) {
    (void)TransactionHandle;
    return h_ZwOpenKey(KeyHandle, DesiredAccess, ObjectAttributes);
}

NTSTATUS h_ZwOpenKeyTransactedEx(PHANDLE KeyHandle, ACCESS_MASK DesiredAccess, OBJECT_ATTRIBUTES* ObjectAttributes, ULONG OpenOptions, HANDLE TransactionHandle) {
    (void)TransactionHandle;
    return h_ZwOpenKeyEx(KeyHandle, DesiredAccess, ObjectAttributes, OpenOptions);
}

void RegNtZw(const char* Base, PVOID Fn) {
    std::string NtName = std::string("Nt") + Base;
    std::string ZwName = std::string("Zw") + Base;
    Provider::AddFuncImpl(NtName.c_str(), Fn);
    Provider::AddFuncImpl(ZwName.c_str(), Fn);
}

} // namespace

namespace NtKtm {

void RegisterExports() {
    // 24 Tm*
    Provider::AddFuncImpl("TmCommitComplete", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmCommitEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmCommitTransaction", h_TmCommitTransaction);
    Provider::AddFuncImpl("TmCreateEnlistment", h_TmCreateEnlistment);
    Provider::AddFuncImpl("TmDereferenceEnlistmentKey", h_TmDereferenceEnlistmentKey);
    Provider::AddFuncImpl("TmEnableCallbacks", h_TmEnableCallbacks);
    Provider::AddFuncImpl("TmGetTransactionId", h_TmGetTransactionId);
    Provider::AddFuncImpl("TmInitializeTransactionManager", h_TmInitializeTransactionManager);
    Provider::AddFuncImpl("TmIsTransactionActive", h_TmIsTransactionActive);
    Provider::AddFuncImpl("TmPrePrepareComplete", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmPrePrepareEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmPrepareComplete", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmPrepareEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmReadOnlyEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmRecoverEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmRecoverResourceManager", h_TmRecoverResourceManager);
    Provider::AddFuncImpl("TmRecoverTransactionManager", h_TmRecoverTransactionManager);
    Provider::AddFuncImpl("TmReferenceEnlistmentKey", h_TmReferenceEnlistmentKey);
    Provider::AddFuncImpl("TmRenameTransactionManager", h_TmRenameTransactionManager);
    Provider::AddFuncImpl("TmRequestOutcomeEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmRollbackComplete", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmRollbackEnlistment", h_TmEnlistmentNoOp);
    Provider::AddFuncImpl("TmRollbackTransaction", h_TmRollbackTransaction);
    Provider::AddFuncImpl("TmSinglePhaseReject", h_TmEnlistmentNoOp);

    // 30 Nt* + 30 Zw*
    RegNtZw("CommitComplete", h_NtEnlistmentNoOp);
    RegNtZw("CommitEnlistment", h_NtEnlistmentNoOp);
    RegNtZw("CommitTransaction", h_NtCommitTransaction);
    RegNtZw("CreateEnlistment", h_NtCreateEnlistment);
    RegNtZw("CreateResourceManager", h_NtCreateResourceManager);
    RegNtZw("CreateTransaction", h_NtCreateTransaction);
    RegNtZw("CreateTransactionManager", h_NtCreateTransactionManager);
    RegNtZw("EnumerateTransactionObject", h_NtEnumerateTransactionObject);
    RegNtZw("GetNotificationResourceManager", h_NtGetNotificationResourceManager);
    RegNtZw("OpenEnlistment", h_NtOpenEnlistment);
    RegNtZw("OpenResourceManager", h_NtOpenResourceManager);
    RegNtZw("OpenTransaction", h_NtOpenTransaction);
    RegNtZw("OpenTransactionManager", h_NtOpenTransactionManager);
    RegNtZw("PrePrepareComplete", h_NtEnlistmentNoOp);
    RegNtZw("PrePrepareEnlistment", h_NtEnlistmentNoOp);
    RegNtZw("PrepareComplete", h_NtEnlistmentNoOp);
    RegNtZw("PrepareEnlistment", h_NtEnlistmentNoOp);
    RegNtZw("QueryInformationEnlistment", h_NtQueryInformationEnlistment);
    RegNtZw("QueryInformationResourceManager", h_NtQueryInformationResourceManager);
    RegNtZw("QueryInformationTransaction", h_NtQueryInformationTransaction);
    RegNtZw("QueryInformationTransactionManager", h_NtQueryInformationTransactionManager);
    RegNtZw("ReadOnlyEnlistment", h_NtReadOnlyEnlistment);
    RegNtZw("RecoverEnlistment", h_NtEnlistmentNoOp);
    RegNtZw("RecoverResourceManager", h_NtRecoverResourceManager);
    RegNtZw("RecoverTransactionManager", h_NtRecoverTransactionManager);
    RegNtZw("RollbackComplete", h_NtEnlistmentNoOp);
    RegNtZw("RollbackEnlistment", h_NtEnlistmentNoOp);
    RegNtZw("RollbackTransaction", h_NtRollbackTransaction);
    RegNtZw("SetInformationEnlistment", h_NtSetInformationEnlistment);
    RegNtZw("SetInformationTransaction", h_NtSetInformationTransaction);

    // 6 Transacted Key ops
    RegNtZw("CreateKeyTransacted", h_ZwCreateKeyTransacted);
    RegNtZw("OpenKeyTransacted", h_ZwOpenKeyTransacted);
    RegNtZw("OpenKeyTransactedEx", h_ZwOpenKeyTransactedEx);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gKtmMu);
    gNextHandle = 0x00007000ULL;
    gGuidSeq = 1u;
    gTms.clear();
    gRms.clear();
    gTxs.clear();
    gEns.clear();
}

} // namespace NtKtm
