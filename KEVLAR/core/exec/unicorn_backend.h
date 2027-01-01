#pragma once

#include "core/exec/cpu_backend.h"

#include <unicorn/unicorn.h>

namespace KevlarBackend {

class UnicornBackend final : public ICpuBackend {
public:
    explicit UnicornBackend(uc_engine* Engine) noexcept : Uc(Engine) {}

    const char* Name() const noexcept override { return "unicorn"; }
    bool ReadReg(CpuReg Reg, uint64_t& OutVal) const override;
    bool WriteReg(CpuReg Reg, uint64_t Val) override;
    bool ReadGprs(std::array<uint64_t, 16>& Out) const override;
    bool WriteGprs(const std::array<uint64_t, 16>& In) override;
    bool ReadMem(uint64_t GuestVa, void* OutBuf, size_t Size) const override;
    bool WriteMem(uint64_t GuestVa, const void* InBuf, size_t Size) override;
    bool MapHostMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot, void* HostPtr) override;
    bool UnmapMemory(uint64_t GuestAddr, uint64_t Size) override;
    bool ProtectMemory(uint64_t GuestAddr, uint64_t Size, MemProt Prot) override;
    RunSliceResult RunSlice(uint64_t StartRip, uint64_t UntilRip, uint64_t TimeoutUs, size_t MaxInsns) override;
    void Stop() override;
    void FlushTlb() override;
    bool ExportState(GuestCpuState& Out) const override;
    bool ImportState(const GuestCpuState& State) override;
    void* NativeHandle() const noexcept override { return Uc; }

private:
    uc_engine* Uc = nullptr;
};

bool ExportUnicornCpuState(uc_engine* Uc, GuestCpuState& Out);
bool ImportUnicornCpuState(uc_engine* Uc, const GuestCpuState& State);

} // namespace KevlarBackend
