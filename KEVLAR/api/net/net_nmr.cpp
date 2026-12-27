#include "api/net/net_nmr.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/process/unicorn_threading.h"
#include "host/providers/provider.h"
#include "include/common.h"
#include <Logger/Logger.h>

#include <array>
#include <cstring>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace NetNmr {
namespace {

constexpr uint32_t kStatusSuccess = 0x00000000u;
constexpr uint32_t kStatusPending = 0x00000103u;
constexpr uint32_t kStatusInvalidParam = 0xC000000Du;
constexpr uint32_t kStatusInsufficientResources = 0xC000009Au;
constexpr uint32_t kStatusNotFound = 0xC0000225u;

constexpr size_t kNpiIdBytes = 16u;
constexpr size_t kSnapshotBytes = 0x38u; // 0x28 RegistrationInstance + 0x10 NPIID GUID

#pragma pack(push, 8)
struct GuestNpiRegistrationInstance {
    uint16_t Version;
    uint16_t Size;
    uint32_t Pad0;
    uint64_t NpiId;
    uint64_t ModuleId;
    uint32_t Number;
    uint32_t Pad1;
    uint64_t NpiSpecificCharacteristics;
};

struct GuestNpiClientChars {
    uint16_t                     Version;
    uint16_t                     Length;
    uint32_t                     Pad0;
    uint64_t                     ClientAttachProvider;
    uint64_t                     ClientDetachProvider;
    uint64_t                     ClientCleanupBindingContext;
    GuestNpiRegistrationInstance ClientRegistrationInstance;
};

struct GuestNpiProviderChars {
    uint16_t                     Version;
    uint16_t                     Length;
    uint32_t                     Pad0;
    uint64_t                     ProviderAttachClient;
    uint64_t                     ProviderDetachClient;
    uint64_t                     ProviderCleanupBindingContext;
    GuestNpiRegistrationInstance ProviderRegistrationInstance;
};
#pragma pack(pop)

static_assert(sizeof(GuestNpiRegistrationInstance) == 0x28, "NPI_REGISTRATION_INSTANCE x64 size mismatch");
static_assert(sizeof(GuestNpiClientChars) == 0x48, "NPI_CLIENT_CHARACTERISTICS x64 size mismatch");
static_assert(sizeof(GuestNpiProviderChars) == 0x48, "NPI_PROVIDER_CHARACTERISTICS x64 size mismatch");

using NpiGuid = std::array<uint8_t, kNpiIdBytes>;

struct NmrClientRecord {
    uint64_t Handle = 0;
    uint64_t Context = 0;
    uint64_t AttachFn = 0;
    uint64_t DetachFn = 0;
    uint64_t CleanupFn = 0;
    uint64_t SnapshotUc = 0;
    NpiGuid  NpiId{};
    bool     Published = false;
    bool     Deregistering = false;
};

struct NmrProviderRecord {
    uint64_t Handle = 0;
    uint64_t Context = 0;
    uint64_t AttachFn = 0;
    uint64_t DetachFn = 0;
    uint64_t CleanupFn = 0;
    uint64_t SnapshotUc = 0;
    NpiGuid  NpiId{};
    bool     Published = false;
    bool     Deregistering = false;
};

enum class BindingState {
    Attaching,
    Attached,
    Detaching,
    Finalized
};

struct NmrBindingRecord {
    uint64_t     BindingHandle = 0;
    uint64_t     ClientHandle = 0;
    uint64_t     ProviderHandle = 0;
    uint64_t     ClientContext = 0;
    uint64_t     ClientSnapshotUc = 0;
    uint64_t     ClientAttachFn = 0;
    uint64_t     ClientDetachFn = 0;
    uint64_t     ClientCleanupFn = 0;
    uint64_t     ClientBindingCtx = 0;
    uint64_t     ClientDispatch = 0;
    uint64_t     ProviderContext = 0;
    uint64_t     ProviderSnapshotUc = 0;
    uint64_t     ProviderAttachFn = 0;
    uint64_t     ProviderDetachFn = 0;
    uint64_t     ProviderCleanupFn = 0;
    uint64_t     ProviderBindingCtx = 0;
    uint64_t     ProviderDispatch = 0;
    BindingState State = BindingState::Attaching;
    bool         BothDetachCalled = false;
    bool         ClientDetachComplete = false;
    bool         ProviderDetachComplete = false;
    bool         CleanupDispatched = false;
};

struct CleanupDispatch {
    uint64_t ClientCleanupFn = 0;
    uint64_t ClientBindingCtx = 0;
    uint64_t ProviderCleanupFn = 0;
    uint64_t ProviderBindingCtx = 0;
};

// Leaf mutex: never held across InvokeGuestFunction / AllocatePool* / FreePool.
std::mutex gNmrMu;
uint64_t gNextClientHandle = 0x4E4D524300000001ULL;
uint64_t gNextProviderHandle = 0x4E4D525000000001ULL;
uint64_t gNextBindingHandle = 0x4E4D524200000001ULL;

std::unordered_map<uint64_t, NmrClientRecord> gClients;
std::unordered_map<uint64_t, NmrProviderRecord> gProviders;
std::unordered_map<uint64_t, NmrBindingRecord> gBindings;

uc_engine* CurUc() {
    auto* U = UnicornThread::GetCurrentEngine();
    return U ? U : UnicornEmu::PrimaryEngine;
}

void SafeFreeGuest(uint64_t Addr) {
    if (!Addr) return;
    auto* U = CurUc();
    if (U && UnicornMem::IsTracked(Addr)) {
        UnicornMem::FreePool(U, Addr);
    }
}

uint64_t AllocSnapshot(uc_engine* U, const GuestNpiRegistrationInstance& Inst, const NpiGuid& Guid) {
    uint64_t SnapUc = UnicornMem::AllocatePoolWithTag(U, kSnapshotBytes, 0x524D4E4Eu);
    if (!SnapUc) return 0;
    GuestNpiRegistrationInstance Copy = Inst;
    Copy.Size = (uint16_t)sizeof(GuestNpiRegistrationInstance);
    Copy.NpiId = SnapUc + sizeof(GuestNpiRegistrationInstance);
    if (!UnicornMem::WriteGuestBytes(U, SnapUc, &Copy, sizeof(Copy)) ||
        !UnicornMem::WriteGuestBytes(U, SnapUc + sizeof(GuestNpiRegistrationInstance), Guid.data(), Guid.size())) {
        UnicornMem::FreePool(U, SnapUc);
        return 0;
    }
    return SnapUc;
}

void InvokeCleanup(const CleanupDispatch& D) {
    if (D.ClientCleanupFn) {
        UnicornEmu::InvokeGuestFunction(D.ClientCleanupFn, D.ClientBindingCtx, 0, 0, 0, 1, nullptr);
    }
    if (D.ProviderCleanupFn) {
        UnicornEmu::InvokeGuestFunction(D.ProviderCleanupFn, D.ProviderBindingCtx, 0, 0, 0, 1, nullptr);
    }
}

void TryFinalizeBinding(uint64_t BindingHandle) {
    CleanupDispatch Disp{};
    bool ShouldDispatch = false;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gBindings.find(BindingHandle);
        if (It == gBindings.end()) return;
        auto& B = It->second;
        if (B.BothDetachCalled && B.ClientDetachComplete && B.ProviderDetachComplete && !B.CleanupDispatched) {
            B.CleanupDispatched = true;
            B.State = BindingState::Finalized;
            Disp.ClientCleanupFn = B.ClientCleanupFn;
            Disp.ClientBindingCtx = B.ClientBindingCtx;
            Disp.ProviderCleanupFn = B.ProviderCleanupFn;
            Disp.ProviderBindingCtx = B.ProviderBindingCtx;
            ShouldDispatch = true;
            gBindings.erase(It);
        }
    }
    if (ShouldDispatch) {
        InvokeCleanup(Disp);
    }
}

void TryAttachPair(uint64_t ClientHandle, uint64_t ProviderHandle) {
    uint64_t BindingHandle = 0;
    uint64_t ClientAttachFn = 0;
    uint64_t ClientCtx = 0;
    uint64_t ProviderSnapUc = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto CIt = gClients.find(ClientHandle);
        auto PIt = gProviders.find(ProviderHandle);
        if (CIt == gClients.end() || PIt == gProviders.end()) return;
        if (!CIt->second.Published || !PIt->second.Published) return;
        if (CIt->second.Deregistering || PIt->second.Deregistering) return;
        if (CIt->second.NpiId != PIt->second.NpiId) return;
        if (!CIt->second.AttachFn) return;

        for (const auto& [H, B] : gBindings) {
            if (B.ClientHandle == ClientHandle && B.ProviderHandle == ProviderHandle && B.State != BindingState::Finalized) {
                return;
            }
        }

        BindingHandle = gNextBindingHandle;
        gNextBindingHandle += 8ULL;

        NmrBindingRecord Rec{};
        Rec.BindingHandle = BindingHandle;
        Rec.ClientHandle = ClientHandle;
        Rec.ProviderHandle = ProviderHandle;
        Rec.ClientContext = CIt->second.Context;
        Rec.ClientSnapshotUc = CIt->second.SnapshotUc;
        Rec.ClientAttachFn = CIt->second.AttachFn;
        Rec.ClientDetachFn = CIt->second.DetachFn;
        Rec.ClientCleanupFn = CIt->second.CleanupFn;
        Rec.ProviderContext = PIt->second.Context;
        Rec.ProviderSnapshotUc = PIt->second.SnapshotUc;
        Rec.ProviderAttachFn = PIt->second.AttachFn;
        Rec.ProviderDetachFn = PIt->second.DetachFn;
        Rec.ProviderCleanupFn = PIt->second.CleanupFn;
        Rec.State = BindingState::Attaching;

        ClientAttachFn = Rec.ClientAttachFn;
        ClientCtx = Rec.ClientContext;
        ProviderSnapUc = Rec.ProviderSnapshotUc;
        gBindings[BindingHandle] = Rec;
    }

    uint64_t Rax = 0;
    bool Ok = UnicornEmu::InvokeGuestFunction(ClientAttachFn, BindingHandle, ClientCtx, ProviderSnapUc, 0, 3, &Rax);
    if (!Ok || (uint32_t)Rax != kStatusSuccess) {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gBindings.find(BindingHandle);
        if (It != gBindings.end() && It->second.State == BindingState::Attaching) {
            gBindings.erase(It);
        }
    }
}

uint32_t DetachBindings(const std::vector<uint64_t>& BindingHandles) {
    bool AnyPending = false;
    for (uint64_t Bh : BindingHandles) {
        uint64_t ClientDetachFn = 0, ClientBindCtx = 0;
        uint64_t ProvDetachFn = 0, ProvBindCtx = 0;
        bool RunDetach = false;
        {
            std::lock_guard<std::mutex> G(gNmrMu);
            auto It = gBindings.find(Bh);
            if (It == gBindings.end()) continue;
            auto& B = It->second;
            if (B.State == BindingState::Finalized) continue;
            if (B.State == BindingState::Detaching) {
                AnyPending = true;
                continue;
            }
            if (B.State != BindingState::Attached) {
                gBindings.erase(It);
                continue;
            }
            B.State = BindingState::Detaching;
            B.BothDetachCalled = false;
            ClientDetachFn = B.ClientDetachFn;
            ClientBindCtx = B.ClientBindingCtx;
            ProvDetachFn = B.ProviderDetachFn;
            ProvBindCtx = B.ProviderBindingCtx;
            RunDetach = true;
        }
        if (!RunDetach) continue;

        bool CliDone = true;
        if (ClientDetachFn) {
            uint64_t Rax = 0;
            bool Ok = UnicornEmu::InvokeGuestFunction(ClientDetachFn, ClientBindCtx, 0, 0, 0, 1, &Rax);
            if (Ok && (uint32_t)Rax == kStatusPending) CliDone = false;
        }

        bool ProvDone = true;
        if (ProvDetachFn) {
            uint64_t Rax = 0;
            bool Ok = UnicornEmu::InvokeGuestFunction(ProvDetachFn, ProvBindCtx, 0, 0, 0, 1, &Rax);
            if (Ok && (uint32_t)Rax == kStatusPending) ProvDone = false;
        }

        bool StillPending = false;
        {
            std::lock_guard<std::mutex> G(gNmrMu);
            auto It = gBindings.find(Bh);
            if (It != gBindings.end()) {
                auto& B = It->second;
                B.BothDetachCalled = true;
                if (CliDone) B.ClientDetachComplete = true;
                if (ProvDone) B.ProviderDetachComplete = true;
                StillPending = !(B.ClientDetachComplete && B.ProviderDetachComplete);
            }
        }
        if (StillPending) {
            AnyPending = true;
        } else {
            TryFinalizeBinding(Bh);
        }
    }
    return AnyPending ? kStatusPending : kStatusSuccess;
}

template <typename Fn>
void AddNmrExport(const char* Name, Fn Hook) {
    Provider::AddFuncImpl(Name, Hook);
    std::string Qual = std::string("netio.sys!") + Name;
    Provider::AddFuncImpl(Qual.c_str(), Hook);
}

// ---------- NMR Exports (9) ----------

uint32_t h_NmrRegisterClient(uint64_t ClientCharsPtr, uint64_t ClientContext, uint64_t OutHandlePtr) {
    auto* U = CurUc();
    if (!U || !ClientCharsPtr || !OutHandlePtr) return kStatusInvalidParam;

    GuestNpiClientChars Chars{};
    if (!UnicornMem::ReadGuestBytes(U, ClientCharsPtr, &Chars, sizeof(Chars))) return kStatusInvalidParam;
    if (Chars.Length < sizeof(GuestNpiClientChars) || !Chars.ClientRegistrationInstance.NpiId) {
        return kStatusInvalidParam;
    }

    NpiGuid Guid{};
    if (!UnicornMem::ReadGuestBytes(U, Chars.ClientRegistrationInstance.NpiId, Guid.data(), Guid.size())) {
        return kStatusInvalidParam;
    }

    uint64_t SnapUc = AllocSnapshot(U, Chars.ClientRegistrationInstance, Guid);
    if (!SnapUc) return kStatusInsufficientResources;

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        Handle = gNextClientHandle;
        gNextClientHandle += 8ULL;

        NmrClientRecord Rec{};
        Rec.Handle = Handle;
        Rec.Context = ClientContext;
        Rec.AttachFn = Chars.ClientAttachProvider;
        Rec.DetachFn = Chars.ClientDetachProvider;
        Rec.CleanupFn = Chars.ClientCleanupBindingContext;
        Rec.SnapshotUc = SnapUc;
        Rec.NpiId = Guid;
        Rec.Published = false;
        gClients[Handle] = Rec;
    }

    // Write *OutHandlePtr outside gNmrMu before publishing and firing callbacks
    const bool WriteOk = UnicornMem::WriteGuestBytes(U, OutHandlePtr, &Handle, sizeof(Handle));
    std::vector<uint64_t> MatchingProviders;
    uint64_t FreeSnapUc = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gClients.find(Handle);
        if (!WriteOk) {
            if (It != gClients.end()) {
                FreeSnapUc = It->second.SnapshotUc;
                gClients.erase(It);
            } else {
                FreeSnapUc = SnapUc;
            }
            Handle = 0;
        } else if (It != gClients.end()) {
            It->second.Published = true;
            for (const auto& [PH, Prov] : gProviders) {
                if (Prov.Published && !Prov.Deregistering && Prov.NpiId == Guid) {
                    MatchingProviders.push_back(PH);
                }
            }
        }
    }
    if (!Handle) {
        SafeFreeGuest(FreeSnapUc);
        return kStatusInvalidParam;
    }

    for (uint64_t PH : MatchingProviders) {
        TryAttachPair(Handle, PH);
    }
    return kStatusSuccess;
}

uint32_t h_NmrRegisterProvider(uint64_t ProviderCharsPtr, uint64_t ProviderContext, uint64_t OutHandlePtr) {
    auto* U = CurUc();
    if (!U || !ProviderCharsPtr || !OutHandlePtr) return kStatusInvalidParam;

    GuestNpiProviderChars Chars{};
    if (!UnicornMem::ReadGuestBytes(U, ProviderCharsPtr, &Chars, sizeof(Chars))) return kStatusInvalidParam;
    if (Chars.Length < sizeof(GuestNpiProviderChars) || !Chars.ProviderRegistrationInstance.NpiId) {
        return kStatusInvalidParam;
    }

    NpiGuid Guid{};
    if (!UnicornMem::ReadGuestBytes(U, Chars.ProviderRegistrationInstance.NpiId, Guid.data(), Guid.size())) {
        return kStatusInvalidParam;
    }

    uint64_t SnapUc = AllocSnapshot(U, Chars.ProviderRegistrationInstance, Guid);
    if (!SnapUc) return kStatusInsufficientResources;

    uint64_t Handle = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        Handle = gNextProviderHandle;
        gNextProviderHandle += 8ULL;

        NmrProviderRecord Rec{};
        Rec.Handle = Handle;
        Rec.Context = ProviderContext;
        Rec.AttachFn = Chars.ProviderAttachClient;
        Rec.DetachFn = Chars.ProviderDetachClient;
        Rec.CleanupFn = Chars.ProviderCleanupBindingContext;
        Rec.SnapshotUc = SnapUc;
        Rec.NpiId = Guid;
        Rec.Published = false;
        gProviders[Handle] = Rec;
    }

    // Write *OutHandlePtr outside gNmrMu before publishing and firing callbacks
    const bool WriteOk = UnicornMem::WriteGuestBytes(U, OutHandlePtr, &Handle, sizeof(Handle));
    std::vector<uint64_t> MatchingClients;
    uint64_t FreeSnapUc = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gProviders.find(Handle);
        if (!WriteOk) {
            if (It != gProviders.end()) {
                FreeSnapUc = It->second.SnapshotUc;
                gProviders.erase(It);
            } else {
                FreeSnapUc = SnapUc;
            }
            Handle = 0;
        } else if (It != gProviders.end()) {
            It->second.Published = true;
            for (const auto& [CH, Cli] : gClients) {
                if (Cli.Published && !Cli.Deregistering && Cli.NpiId == Guid) {
                    MatchingClients.push_back(CH);
                }
            }
        }
    }
    if (!Handle) {
        SafeFreeGuest(FreeSnapUc);
        return kStatusInvalidParam;
    }

    for (uint64_t CH : MatchingClients) {
        TryAttachPair(CH, Handle);
    }
    return kStatusSuccess;
}

uint32_t h_NmrClientAttachProvider(
    uint64_t BindingHandle,
    uint64_t ClientBindingCtx,
    uint64_t ClientDispatch,
    uint64_t OutProvBindingCtxPtr,
    uint64_t OutProvDispatchPtr)
{
    auto* U = CurUc();
    if (!U || !BindingHandle) return kStatusInvalidParam;

    uint64_t ProvAttachFn = 0;
    uint64_t ProvCtx = 0;
    uint64_t ClientSnapUc = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gBindings.find(BindingHandle);
        if (It == gBindings.end() || It->second.State != BindingState::Attaching) {
            return kStatusNotFound;
        }
        It->second.ClientBindingCtx = ClientBindingCtx;
        It->second.ClientDispatch = ClientDispatch;
        ProvAttachFn = It->second.ProviderAttachFn;
        ProvCtx = It->second.ProviderContext;
        ClientSnapUc = It->second.ClientSnapshotUc;
    }

    if (!ProvAttachFn) {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gBindings.find(BindingHandle);
        if (It != gBindings.end() && It->second.State == BindingState::Attaching) {
            It->second.State = BindingState::Attached;
        }
        return kStatusSuccess;
    }

    uint64_t Rax = 0;
    bool Ok = UnicornEmu::InvokeGuestFunction(
        ProvAttachFn,
        BindingHandle,
        ProvCtx,
        ClientSnapUc,
        ClientBindingCtx,
        7,
        &Rax,
        0xFF,
        0xFFFFFFFFu,
        0x40000ULL,
        ClientDispatch,
        OutProvBindingCtxPtr,
        nullptr,
        OutProvDispatchPtr);

    uint32_t Status = Ok ? (uint32_t)Rax : kStatusInvalidParam;
    uint64_t ProvBindCtxVal = 0;
    uint64_t ProvDispatchVal = 0;
    if (Status == kStatusSuccess) {
        if (OutProvBindingCtxPtr) UnicornMem::ReadGuestBytes(U, OutProvBindingCtxPtr, &ProvBindCtxVal, 8);
        if (OutProvDispatchPtr) UnicornMem::ReadGuestBytes(U, OutProvDispatchPtr, &ProvDispatchVal, 8);
    }

    std::lock_guard<std::mutex> G(gNmrMu);
    auto It = gBindings.find(BindingHandle);
    if (It != gBindings.end()) {
        if (Status == kStatusSuccess) {
            It->second.ProviderBindingCtx = ProvBindCtxVal;
            It->second.ProviderDispatch = ProvDispatchVal;
            It->second.State = BindingState::Attached;
        } else {
            gBindings.erase(It);
        }
    }
    return Status;
}

uint32_t h_NmrDeregisterClient(uint64_t ClientHandle) {
    if (!ClientHandle) return kStatusInvalidParam;
    std::vector<uint64_t> Bindings;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gClients.find(ClientHandle);
        if (It == gClients.end()) return kStatusNotFound;
        It->second.Deregistering = true;
        for (const auto& [Bh, B] : gBindings) {
            if (B.ClientHandle == ClientHandle) Bindings.push_back(Bh);
        }
    }
    return DetachBindings(Bindings);
}

uint32_t h_NmrDeregisterProvider(uint64_t ProviderHandle) {
    if (!ProviderHandle) return kStatusInvalidParam;
    std::vector<uint64_t> Bindings;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gProviders.find(ProviderHandle);
        if (It == gProviders.end()) return kStatusNotFound;
        It->second.Deregistering = true;
        for (const auto& [Bh, B] : gBindings) {
            if (B.ProviderHandle == ProviderHandle) Bindings.push_back(Bh);
        }
    }
    return DetachBindings(Bindings);
}

void h_NmrClientDetachProviderComplete(uint64_t BindingHandle) {
    if (!BindingHandle) return;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gBindings.find(BindingHandle);
        if (It == gBindings.end()) return;
        It->second.ClientDetachComplete = true;
    }
    TryFinalizeBinding(BindingHandle);
}

void h_NmrProviderDetachClientComplete(uint64_t BindingHandle) {
    if (!BindingHandle) return;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        auto It = gBindings.find(BindingHandle);
        if (It == gBindings.end()) return;
        It->second.ProviderDetachComplete = true;
    }
    TryFinalizeBinding(BindingHandle);
}

uint32_t h_NmrWaitForClientDeregisterComplete(uint64_t ClientHandle) {
    if (!ClientHandle) return kStatusInvalidParam;
    std::vector<CleanupDispatch> Cleanups;
    uint64_t SnapUc = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        for (auto It = gBindings.begin(); It != gBindings.end(); ) {
            if (It->second.ClientHandle == ClientHandle) {
                auto& B = It->second;
                if (!B.CleanupDispatched && B.State != BindingState::Attaching) {
                    B.CleanupDispatched = true;
                    Cleanups.push_back({ B.ClientCleanupFn, B.ClientBindingCtx, B.ProviderCleanupFn, B.ProviderBindingCtx });
                }
                It = gBindings.erase(It);
            } else {
                ++It;
            }
        }
        auto CIt = gClients.find(ClientHandle);
        if (CIt == gClients.end()) return kStatusNotFound;
        SnapUc = CIt->second.SnapshotUc;
        gClients.erase(CIt);
    }
    for (const auto& D : Cleanups) InvokeCleanup(D);
    SafeFreeGuest(SnapUc);
    return kStatusSuccess;
}

uint32_t h_NmrWaitForProviderDeregisterComplete(uint64_t ProviderHandle) {
    if (!ProviderHandle) return kStatusInvalidParam;
    std::vector<CleanupDispatch> Cleanups;
    uint64_t SnapUc = 0;
    {
        std::lock_guard<std::mutex> G(gNmrMu);
        for (auto It = gBindings.begin(); It != gBindings.end(); ) {
            if (It->second.ProviderHandle == ProviderHandle) {
                auto& B = It->second;
                if (!B.CleanupDispatched && B.State != BindingState::Attaching) {
                    B.CleanupDispatched = true;
                    Cleanups.push_back({ B.ClientCleanupFn, B.ClientBindingCtx, B.ProviderCleanupFn, B.ProviderBindingCtx });
                }
                It = gBindings.erase(It);
            } else {
                ++It;
            }
        }
        auto PIt = gProviders.find(ProviderHandle);
        if (PIt == gProviders.end()) return kStatusNotFound;
        SnapUc = PIt->second.SnapshotUc;
        gProviders.erase(PIt);
    }
    for (const auto& D : Cleanups) InvokeCleanup(D);
    SafeFreeGuest(SnapUc);
    return kStatusSuccess;
}

} // namespace

void RegisterExports() {
    AddNmrExport("NmrRegisterClient", h_NmrRegisterClient);
    AddNmrExport("NmrDeregisterClient", h_NmrDeregisterClient);
    AddNmrExport("NmrWaitForClientDeregisterComplete", h_NmrWaitForClientDeregisterComplete);
    AddNmrExport("NmrRegisterProvider", h_NmrRegisterProvider);
    AddNmrExport("NmrDeregisterProvider", h_NmrDeregisterProvider);
    AddNmrExport("NmrWaitForProviderDeregisterComplete", h_NmrWaitForProviderDeregisterComplete);
    AddNmrExport("NmrClientAttachProvider", h_NmrClientAttachProvider);
    AddNmrExport("NmrProviderDetachClientComplete", h_NmrProviderDetachClientComplete);
    AddNmrExport("NmrClientDetachProviderComplete", h_NmrClientDetachProviderComplete);
}

void ResetAll() {
    std::lock_guard<std::mutex> G(gNmrMu);
    gClients.clear();
    gProviders.clear();
    gBindings.clear();
    gNextClientHandle = 0x4E4D524300000001ULL;
    gNextProviderHandle = 0x4E4D525000000001ULL;
    gNextBindingHandle = 0x4E4D524200000001ULL;
}

} // namespace NetNmr
