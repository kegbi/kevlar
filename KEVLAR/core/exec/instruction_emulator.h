#pragma once

#include <unicorn/unicorn.h>
#include <cstdint>

namespace InsnEmulator {

struct PendingInsnFault {
    bool Active;
    uint32_t ExceptionCode;
    uint64_t FaultAddress;
    uint64_t AccessType;
};

PendingInsnFault& GetPendingInsnFault();

void Initialize();

bool TryEmulate(uc_engine* Uc, uint64_t Rip);

void PatchYmmInstructions(uc_engine* Uc, uint64_t DriverBase, uint64_t DriverSize);
void ClearEngineXcr0(uc_engine* Uc);
uint64_t GetEngineXcr0(uc_engine* Uc);
void SetEngineXcr0(uc_engine* Uc, uint64_t Val);

}
