#include "flt_internal.h"
#include "host/config/kevlar_telemetry.h"
#include <algorithm>
#include <cstdio>
#include <ostream>

namespace FltDetail {

std::string EncodeWideHexFlt(const std::wstring& W) {
    if (W.empty()) return "-";
    static const char kHex[] = "0123456789abcdef";
    std::string Out;
    Out.reserve(W.size() * 4);
    for (wchar_t Ch : W) {
        uint16_t V = (uint16_t)Ch;
        Out.push_back(kHex[(V >> 12) & 0xFu]);
        Out.push_back(kHex[(V >> 8) & 0xFu]);
        Out.push_back(kHex[(V >> 4) & 0xFu]);
        Out.push_back(kHex[V & 0xFu]);
    }
    return Out;
}

std::wstring DecodeWideHexFlt(const std::string& H) {
    if (H.empty() || H == "-") return {};
    auto Nib = [](char C) -> int {
        if (C >= '0' && C <= '9') return C - '0';
        if (C >= 'a' && C <= 'f') return C - 'a' + 10;
        if (C >= 'A' && C <= 'F') return C - 'A' + 10;
        return -1;
    };
    std::wstring Out;
    Out.reserve(H.size() / 4);
    for (size_t I = 0; I + 3 < H.size(); I += 4) {
        int N0 = Nib(H[I]), N1 = Nib(H[I + 1]), N2 = Nib(H[I + 2]), N3 = Nib(H[I + 3]);
        if (N0 < 0 || N1 < 0 || N2 < 0 || N3 < 0) break;
        Out.push_back((wchar_t)((N0 << 12) | (N1 << 8) | (N2 << 4) | N3));
    }
    return Out;
}

} // namespace FltDetail

void FltExportSnapshot(std::ostream& Out) {
    {
        std::lock_guard<std::mutex> Guard(FltDetail::gFltStateMu);
        char Buf[256] = {};
        for (const auto& [FilterUc, Ent] : FltDetail::gFltFilters) {
            snprintf(Buf, sizeof(Buf), "flt\t0x%llx\t0x%llx\t0x%x\t0x%llx\t0x%x\t0x%x\t0x%x\n",
                (unsigned long long)FilterUc,
                (unsigned long long)Ent.UnloadCallbackUc,
                Ent.UnloadInvoked ? 1u : 0u,
                (unsigned long long)Ent.DriverObjectUc,
                Ent.FilteringStarted ? 1u : 0u,
                (unsigned)Ent.Flags,
                (unsigned)Ent.Version);
            Out << Buf;
            for (const auto& Op : Ent.OpRegs) {
                snprintf(Buf, sizeof(Buf), "flt_op\t0x%llx\t0x%x\t0x%x\t0x%llx\t0x%llx\n",
                    (unsigned long long)FilterUc,
                    (unsigned)Op.MajorFunction,
                    (unsigned)Op.Flags,
                    (unsigned long long)Op.PreOperationUc,
                    (unsigned long long)Op.PostOperationUc);
                Out << Buf;
            }
        }
        for (const auto& [VolUc, Vol] : FltDetail::gFltVolumes) {
            snprintf(Buf, sizeof(Buf), "flt_vol\t0x%llx\t0x%llx\t0x%x\t0x%x\t",
                (unsigned long long)VolUc,
                (unsigned long long)Vol.DiskDeviceUc,
                (unsigned)Vol.DeviceType,
                (unsigned)Vol.FileSystemType);
            Out << Buf << FltDetail::EncodeWideHexFlt(Vol.VolumeName) << "\n";
        }
        for (const auto& [InstUc, Inst] : FltDetail::gFltInstances) {
            snprintf(Buf, sizeof(Buf), "flt_inst\t0x%llx\t0x%llx\t0x%llx\t0x%x\n",
                (unsigned long long)InstUc,
                (unsigned long long)Inst.FilterUc,
                (unsigned long long)Inst.VolumeUc,
                Inst.Attached ? 1u : 0u);
            Out << Buf;
        }
    }
    FltDetail::ExportPortsSnapshot(Out);
}

void FltImportSnapshotRow(uint64_t FilterUc, uint64_t UnloadCallbackUc, bool UnloadInvoked,
    uint64_t DriverObjUc, bool FilteringStarted, uint32_t Flags, uint16_t Version)
{
    if (!FilterUc) return;
    {
        std::lock_guard<std::mutex> Guard(FltDetail::gFltStateMu);
        FltDetail::FltFilterState St;
        St.FilterUc = FilterUc;
        St.UnloadCallbackUc = UnloadCallbackUc;
        St.UnloadInvoked = UnloadInvoked;
        St.DriverObjectUc = DriverObjUc;
        St.FilteringStarted = FilteringStarted;
        St.Flags = Flags;
        St.Version = Version;
        FltDetail::gFltFilters[FilterUc] = std::move(St);
    }
    KevlarTelemetry::RecordFltFilter(FilterUc);
}

void FltImportOpSnapshotRow(uint64_t FilterUc, uint8_t MajorFunction, uint32_t Flags, uint64_t PreOpUc, uint64_t PostOpUc) {
    if (!FilterUc) return;
    std::lock_guard<std::mutex> Guard(FltDetail::gFltStateMu);
    auto It = FltDetail::gFltFilters.find(FilterUc);
    if (It == FltDetail::gFltFilters.end()) return;
    FltDetail::FltOpRegEntry Op;
    Op.MajorFunction = MajorFunction;
    Op.Flags = Flags;
    Op.PreOperationUc = PreOpUc;
    Op.PostOperationUc = PostOpUc;
    It->second.OpRegs.push_back(Op);
}

void FltImportVolumeSnapshotRow(uint64_t VolumeUc, uint64_t DiskDevUc, uint32_t DevType, uint32_t FsType, const std::string& HexName) {
    if (!VolumeUc) return;
    std::lock_guard<std::mutex> Guard(FltDetail::gFltStateMu);
    FltDetail::FltVolumeState Vol;
    Vol.VolumeUc = VolumeUc;
    Vol.DiskDeviceUc = DiskDevUc;
    Vol.DeviceType = DevType;
    Vol.FileSystemType = FsType;
    Vol.VolumeName = FltDetail::DecodeWideHexFlt(HexName);
    if (Vol.VolumeName.empty()) Vol.VolumeName = L"\\Device\\HarddiskVolume3";
    Vol.RealDeviceName = Vol.VolumeName;
    FltDetail::gFltVolumes[VolumeUc] = std::move(Vol);
}

void FltImportInstanceSnapshotRow(uint64_t InstanceUc, uint64_t FilterUc, uint64_t VolumeUc, bool Attached) {
    if (!InstanceUc || !FilterUc) return;
    std::lock_guard<std::mutex> Guard(FltDetail::gFltStateMu);
    FltDetail::FltInstanceState Inst;
    Inst.InstanceUc = InstanceUc;
    Inst.FilterUc = FilterUc;
    Inst.VolumeUc = VolumeUc;
    Inst.Attached = Attached;
    FltDetail::gFltInstances[InstanceUc] = Inst;
    auto Fit = FltDetail::gFltFilters.find(FilterUc);
    if (Fit != FltDetail::gFltFilters.end()) {
        auto& V = Fit->second.Instances;
        if (std::find(V.begin(), V.end(), InstanceUc) == V.end()) {
            V.push_back(InstanceUc);
        }
    }
}

void FltImportPortSnapshotRow(uint64_t ServerPortUc, uint64_t FilterUc, uint64_t Cookie,
    uint64_t ConnectCb, uint64_t DisconnectCb, uint64_t MessageCb, int32_t MaxConn, const std::string& HexPortName)
{
    FltDetail::ImportPortSnapshotRow(ServerPortUc, FilterUc, Cookie, ConnectCb, DisconnectCb, MessageCb, MaxConn, HexPortName);
}

void FltResetSnapshotState() {
    FltMgr::ResetAll();
}
