#include "host/snapshot/kevlar_snapshot_internal.h"
#include "api/ob/ob_directory.h"
#include "core/exec/unicorn_engine.h"
#include "core/memory/unicorn_memory.h"
#include "core/object/handle_manager.h"
#include <Logger/Logger.h>
#include <algorithm>
#include <bcrypt.h>
#include <cstring>
#include <fstream>
#include <malloc.h>
#include <utility>
#include <vector>

namespace KevlarSnapshot::detail {

namespace fs = std::filesystem;

bool ComputeDriverFileSha256(const std::string& Path, uint64_t& OutSize, uint8_t OutSha256[32]) {
    OutSize = 0;
    memset(OutSha256, 0, 32);
    if (Path.empty()) return false;

    std::ifstream In(Path, std::ios::binary);
    if (!In.is_open()) return false;

    BCRYPT_ALG_HANDLE Alg = nullptr;
    BCRYPT_HASH_HANDLE Hash = nullptr;
    bool Ok = false;
    if (BCryptOpenAlgorithmProvider(&Alg, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0)
        return false;
    DWORD ObjLen = 0, CbRes = 0;
    if (BCryptGetProperty(Alg, BCRYPT_OBJECT_LENGTH, (PUCHAR)&ObjLen, sizeof(ObjLen), &CbRes, 0) >= 0 && ObjLen > 0) {
        std::vector<uint8_t> HashObj(ObjLen);
        if (BCryptCreateHash(Alg, &Hash, HashObj.data(), ObjLen, nullptr, 0, 0) >= 0) {
            std::vector<char> Buf(64 * 1024);
            bool HashOk = true;
            uint64_t Total = 0;
            while (In) {
                In.read(Buf.data(), (std::streamsize)Buf.size());
                std::streamsize Got = In.gcount();
                if (Got > 0) {
                    Total += (uint64_t)Got;
                    if (BCryptHashData(Hash, (PUCHAR)Buf.data(), (ULONG)Got, 0) < 0) {
                        HashOk = false;
                        break;
                    }
                }
            }
            if (HashOk && BCryptFinishHash(Hash, OutSha256, 32, 0) >= 0) {
                OutSize = Total;
                Ok = true;
            }
            BCryptDestroyHash(Hash);
        }
    }
    BCryptCloseAlgorithmProvider(Alg, 0);
    return Ok;
}

bool IsSafeSnapshotLeafFilename(const fs::path& Root, const std::string& Name) {
    if (Name.empty() || Name.size() > 128) return false;
    if (Name == "." || Name == "..") return false;
    if (Name.find("..") != std::string::npos) return false;
    for (unsigned char C : Name) {
        if (C < 0x20 || C == 0x7F) return false;
        if (C == '/' || C == '\\' || C == ':') return false;
    }
    fs::path Leaf(Name);
    if (Leaf.is_absolute() || Leaf.has_parent_path() || Leaf.has_root_name() || Leaf.has_root_directory())
        return false;
    std::error_code Ec1, Ec2;
    fs::path CanonRoot = fs::weakly_canonical(Root, Ec1);
    fs::path CanonTarget = fs::weakly_canonical(Root / Leaf, Ec2);
    if (Ec1 || Ec2) return false;
    if (CanonTarget.parent_path() != CanonRoot) return false;
    return true;
}

void CaptureV4SysRegs(uc_engine* Uc, SnapshotExtV4& Ext) {
    if (!Uc) return;
    uc_reg_read(Uc, UC_X86_REG_CR0, &Ext.Cr0);
    uc_reg_read(Uc, UC_X86_REG_CR4, &Ext.Cr4);
    uc_x86_msr EferMsr{ 0xC0000080u, 0 };
    if (uc_reg_read(Uc, UC_X86_REG_MSR, &EferMsr) == UC_ERR_OK) {
        Ext.Efer = EferMsr.value;
    }
    uc_x86_mmr Gdtr{};
    if (uc_reg_read(Uc, UC_X86_REG_GDTR, &Gdtr) == UC_ERR_OK) {
        Ext.GdtrBase = Gdtr.base;
        Ext.GdtrLimit = Gdtr.limit;
    }
    uc_x86_mmr Idtr{};
    if (uc_reg_read(Uc, UC_X86_REG_IDTR, &Idtr) == UC_ERR_OK) {
        Ext.IdtrBase = Idtr.base;
        Ext.IdtrLimit = Idtr.limit;
    }
}

void RestoreV4SysRegs(uc_engine* Uc, const SnapshotExtV4& Ext) {
    if (!Uc) return;
    if (Ext.Cr0) uc_reg_write(Uc, UC_X86_REG_CR0, &Ext.Cr0);
    if (Ext.Cr4) uc_reg_write(Uc, UC_X86_REG_CR4, &Ext.Cr4);
    if (Ext.Efer) {
        uc_x86_msr EferMsr{ 0xC0000080u, Ext.Efer };
        uc_reg_write(Uc, UC_X86_REG_MSR, &EferMsr);
    }
    if (Ext.GdtrBase) {
        uc_x86_mmr Gdtr{};
        Gdtr.base = Ext.GdtrBase;
        Gdtr.limit = Ext.GdtrLimit;
        uc_reg_write(Uc, UC_X86_REG_GDTR, &Gdtr);
    }
    if (Ext.IdtrBase) {
        uc_x86_mmr Idtr{};
        Idtr.base = Ext.IdtrBase;
        Idtr.limit = Ext.IdtrLimit;
        uc_reg_write(Uc, UC_X86_REG_IDTR, &Idtr);
    }
}

bool SaveSnapshotV4Sidecars(const fs::path& Root, uint32_t& OutPoolCount, uint32_t& OutHandleCount, uint32_t& OutObjDirCount) {
    OutPoolCount = 0;
    OutHandleCount = 0;
    OutObjDirCount = 0;
    {
        std::ofstream PoolOut(Root / "pool_meta.tsv", std::ios::binary | std::ios::trunc);
        if (!PoolOut.is_open()) return false;
        UnicornMem::ExportPoolMetadata(PoolOut, OutPoolCount);
        if (!PoolOut.good()) return false;
    }
    {
        std::ofstream HandleOut(Root / "handles.tsv", std::ios::binary | std::ios::trunc);
        if (!HandleOut.is_open()) return false;
        HandleManager::ExportSnapshotRows(HandleOut, OutHandleCount);
        if (!HandleOut.good()) return false;
    }
    {
        std::ofstream ObjDirOut(Root / "objdir.tsv", std::ios::binary | std::ios::trunc);
        if (!ObjDirOut.is_open()) return false;
        ObjectDirectoryManager::ExportSnapshotRows(ObjDirOut, OutObjDirCount);
        if (!ObjDirOut.good()) return false;
    }
    return true;
}

bool LoadSnapshotV4Sidecars(const fs::path& Root, uint32_t ExpectedPoolCount, uint32_t ExpectedHandleCount, uint32_t ExpectedObjDirCount) {
    {
        std::ifstream PoolIn(Root / "pool_meta.tsv", std::ios::binary);
        if (!PoolIn.is_open()) {
            Logger::Log("{RED}[SNAPSHOT] Missing pool_meta.tsv{RESET}\n");
            return false;
        }
        if (!UnicornMem::ImportPoolMetadata(PoolIn, ExpectedPoolCount)) {
            Logger::Log("{RED}[SNAPSHOT] Corrupt or mismatched pool_meta.tsv (expected %u){RESET}\n", ExpectedPoolCount);
            return false;
        }
    }
    {
        std::ifstream HandleIn(Root / "handles.tsv", std::ios::binary);
        if (!HandleIn.is_open()) {
            Logger::Log("{RED}[SNAPSHOT] Missing handles.tsv{RESET}\n");
            return false;
        }
        if (!HandleManager::ImportSnapshotRows(HandleIn, ExpectedHandleCount)) {
            Logger::Log("{RED}[SNAPSHOT] Corrupt or mismatched handles.tsv (expected %u){RESET}\n", ExpectedHandleCount);
            return false;
        }
    }
    {
        std::ifstream ObjDirIn(Root / "objdir.tsv", std::ios::binary);
        if (!ObjDirIn.is_open()) {
            Logger::Log("{RED}[SNAPSHOT] Missing objdir.tsv{RESET}\n");
            return false;
        }
        if (!ObjectDirectoryManager::ImportSnapshotRows(ObjDirIn, ExpectedObjDirCount)) {
            Logger::Log("{RED}[SNAPSHOT] Corrupt or mismatched objdir.tsv (expected %u){RESET}\n", ExpectedObjDirCount);
            return false;
        }
    }
    return true;
}

bool RestoreSnapshotRegionsCoalesced(
    uc_engine* Uc,
    const fs::path& Root,
    const std::vector<SnapshotRegionEntry>& RegionEntries,
    uint32_t& OutRestored)
{
    OutRestored = 0;
    struct PendingRegion {
        uint64_t Begin = 0;
        uint64_t RawSize = 0;
        uint64_t AlignedSize = 0;
        uint32_t EffPerms = UC_PROT_ALL;
        std::vector<uint8_t> Buf;
    };
    std::vector<PendingRegion> Pending;
    for (const auto& RE : RegionEntries) {
        std::ifstream MemIn(Root / RE.FileName, std::ios::binary);
        if (!MemIn.is_open()) return false;
        std::vector<uint8_t> Buf(RE.Size);
        MemIn.read((char*)Buf.data(), (std::streamsize)RE.Size);
        if (!MemIn) return false;

        uint32_t EffPerms = (RE.Perms <= UC_PROT_ALL) ? RE.Perms : UC_PROT_ALL;
        if (uc_mem_write(Uc, RE.Begin, Buf.data(), (size_t)RE.Size) == UC_ERR_OK) {
            UnicornMem::SetPageProtection(Uc, RE.Begin, RE.Size, EffPerms);
            OutRestored++;
        } else {
            Pending.push_back({ RE.Begin, RE.Size, PAGE_ALIGN_UP(RE.Size), EffPerms, std::move(Buf) });
        }
    }
    if (Pending.empty()) {
        return true;
    }

    std::sort(Pending.begin(), Pending.end(), [](const PendingRegion& A, const PendingRegion& B) {
        return A.Begin < B.Begin;
    });

    constexpr uint64_t kMaxSlabBytes = 512ULL * 1024ULL * 1024ULL;
    uint32_t SlabCount = 0;
    size_t I = 0;
    while (I < Pending.size()) {
        const uint64_t RunBegin = Pending[I].Begin;
        const uint32_t RunPerms = Pending[I].EffPerms;
        const bool RunHighHalf = (RunBegin >= 0xFFFF000000000000ULL);
        uint64_t RunEnd = RunBegin + Pending[I].AlignedSize;
        size_t J = I + 1;
        while (J < Pending.size()) {
            const auto& Next = Pending[J];
            const bool NextHighHalf = (Next.Begin >= 0xFFFF000000000000ULL);
            if (Next.Begin != RunEnd || Next.EffPerms != RunPerms || NextHighHalf != RunHighHalf)
                break;
            if ((RunEnd - RunBegin) + Next.AlignedSize > kMaxSlabBytes)
                break;
            RunEnd += Next.AlignedSize;
            J++;
        }

        const uint64_t RunSize = RunEnd - RunBegin;
        void* SlabHost = _aligned_malloc((size_t)RunSize, 0x1000);
        bool SlabOk = false;
        if (SlabHost) {
            memset(SlabHost, 0, (size_t)RunSize);
            std::vector<std::pair<uint64_t, uint64_t>> SubAllocs;
            SubAllocs.reserve(J - I);
            for (size_t K = I; K < J; ++K) {
                memcpy(static_cast<uint8_t*>(SlabHost) + (Pending[K].Begin - RunBegin),
                    Pending[K].Buf.data(), (size_t)Pending[K].RawSize);
                SubAllocs.emplace_back(Pending[K].Begin, Pending[K].AlignedSize);
            }
            uc_err MapErr = UC_ERR_OK;
            {
                std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                MapErr = uc_mem_map_ptr(Uc, RunBegin, RunSize, RunPerms, SlabHost);
            }
            if (MapErr == UC_ERR_OK) {
                UnicornMem::TrackSnapshotSlab(RunBegin, SlabHost, RunSize, RunPerms, SubAllocs);
                if (RunPerms != UC_PROT_ALL) {
                    UnicornMem::SetPageProtection(Uc, RunBegin, RunSize, RunPerms);
                }
                OutRestored += (uint32_t)(J - I);
                SlabCount++;
                SlabOk = true;
            } else {
                _aligned_free(SlabHost);
            }
        }
        if (!SlabOk) {
            for (size_t K = I; K < J; ++K) {
                const auto& P = Pending[K];
                void* HostAlloc = _aligned_malloc((size_t)P.AlignedSize, 0x1000);
                if (!HostAlloc) continue;
                memset(HostAlloc, 0, (size_t)P.AlignedSize);
                memcpy(HostAlloc, P.Buf.data(), (size_t)P.RawSize);
                uc_err MapErr = UC_ERR_OK;
                {
                    std::lock_guard<std::mutex> MapGuard(UnicornEmu::UcMapLock);
                    MapErr = uc_mem_map_ptr(Uc, P.Begin, P.AlignedSize, P.EffPerms, HostAlloc);
                }
                if (MapErr == UC_ERR_OK) {
                    UnicornMem::TrackExistingRegion(P.Begin, HostAlloc, P.AlignedSize, "SnapshotRegion", P.EffPerms);
                    if (P.EffPerms != UC_PROT_ALL) {
                        UnicornMem::SetPageProtection(Uc, P.Begin, P.AlignedSize, P.EffPerms);
                    }
                    OutRestored++;
                    SlabCount++;
                } else {
                    _aligned_free(HostAlloc);
                }
            }
        }
        I = J;
    }

    Logger::Log("{GRN}[SNAPSHOT] Coalesced %u unmapped regions into %u slabs{RESET}\n",
        (unsigned)Pending.size(), (unsigned)SlabCount);
    return true;
}

} // namespace KevlarSnapshot::detail
