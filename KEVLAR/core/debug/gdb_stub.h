#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>

namespace GdbStub {
    bool Start(uc_engine* Uc, uint16_t Port, uint64_t InitialRip);
    void AttachEngine(uc_engine* Uc, uint64_t ThreadId = 0);
    void DetachEngine(uc_engine* Uc);
    void Shutdown(uint8_t ExitStatus = 0);
    bool IsActive();
    bool IsPaused();

    // Notify an attached GDB client of a trap or unhandled fault (e.g., SIGTRAP=5, SIGILL=4, SIGFPE=8, SIGSEGV=11).
    // Returns true if a GDB session was active and handled the stop loop.
    bool NotifyTrap(
        uc_engine* Uc,
        uint64_t TrapRip,
        uint8_t SignalNo,
        bool* OutRedirectedRip = nullptr,
        uint64_t* OutNewRip = nullptr,
        bool WillReenterAtTrapRip = false,
        bool* OutRipExplicitlyWritten = nullptr);

    void SnapshotEngineRegInfo(uc_engine* Engine, uc_engine* TrapUc, uint64_t& OutRip, uint64_t& OutRsp);

    void EnterGuestExec(uc_engine* Uc);
    void ExitGuestExec(uc_engine* Uc);
    void EnterHostCallback(uc_engine* Uc);
    void ExitHostCallback(uc_engine* Uc);

    struct ScopedGuestExec {
        uc_engine* Target;
        bool WasActive;
        explicit ScopedGuestExec(uc_engine* U) : Target(U), WasActive(IsActive()) {
            if (WasActive) EnterGuestExec(Target);
        }
        ~ScopedGuestExec() {
            if (Target && (WasActive || IsActive())) ExitGuestExec(Target);
        }
    };

    struct ScopedHostCallback {
        uc_engine* Target;
        bool WasActive;
        explicit ScopedHostCallback(uc_engine* U) : Target(U), WasActive(IsActive()) {
            if (WasActive) EnterHostCallback(Target);
        }
        ~ScopedHostCallback() {
            if (WasActive || IsActive()) ExitHostCallback(Target);
        }
    };
}
