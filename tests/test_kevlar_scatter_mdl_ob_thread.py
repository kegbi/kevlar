#!/usr/bin/env python3
"""Adversarial unit tests for scatter/gather MMIO & MDL PFNs, snapshot physical/alias fidelity, live Ob callbacks, thread info, section/FSCTL/registry probes, and RtlVirtualUnwind handler semantics."""
from __future__ import annotations

import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

try:
    from ._synth_pe64 import (
        RAX,
        RBX,
        RCX,
        RDX,
        RSI,
        RDI,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )
except ImportError:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    from _synth_pe64 import (  # type: ignore[no-redef]
        RAX,
        RBX,
        RCX,
        RDX,
        RSI,
        RDI,
        R8,
        R9,
        R12,
        R13,
        R14,
        R15,
        Asm64,
        KevlarTestBase,
        build_synthetic_sys,
    )


def _put_wstr(buf: bytearray, off: int, text: str) -> tuple[int, int]:
    raw = text.encode("utf-16le")
    buf[off : off + len(raw) + 2] = raw + b"\x00\x00"
    return len(raw), len(raw) + 2


def _emit_init_oa(a: Asm64, oa_rva: int, us_rva: int, wstr_rva: int, byte_len: int) -> None:
    a.mov_reg_imm64(RAX, (byte_len & 0xFFFF) | (((byte_len + 2) & 0xFFFF) << 16))
    a.mov_rva64_rax(us_rva)
    a.lea_reg_rva(RAX, wstr_rva)
    a.mov_rva64_rax(us_rva + 8)

    a.mov_reg_imm64(RAX, 48)
    a.mov_rva64_rax(oa_rva + 0x00)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x08)
    a.lea_reg_rva(RAX, us_rva)
    a.mov_rva64_rax(oa_rva + 0x10)
    a.mov_reg_imm64(RAX, 0x40)  # OBJ_CASE_INSENSITIVE
    a.mov_rva64_rax(oa_rva + 0x18)
    a.xor_reg_reg(RAX)
    a.mov_rva64_rax(oa_rva + 0x20)
    a.mov_rva64_rax(oa_rva + 0x28)


@unittest.skipUnless(sys.platform == "win32", "KEVLAR x64 driver emulator runs on Windows")
class TestKevlarScatterMdlObThread(KevlarTestBase):
    def test_scatter_gather_mmio_mdl_pfn_and_dma_bounds(self) -> None:
        imports = [
            "ExAllocatePoolWithTag",
            "ExFreePoolWithTag",
            "MmGetPhysicalAddress",
            "MmMapIoSpace",
            "MmUnmapIoSpace",
            "MmMapLockedPagesSpecifyCache",
            "MmUnmapLockedPages",
            "MmAllocateContiguousMemorySpecifyCache",
            "MmFreeContiguousMemory",
        ]

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.push_reg(R14)
            a.push_reg(R15)
            a.sub_rsp(0x50)

            # 1) Allocate two separate 4 KB pool pages P1 and P2 separated by a pad allocation
            # so their host heap blocks are non-adjacent, while MmGetPhysicalAddress assigns
            # consecutive physical pages PA1 and PA2 == PA1 + 0x1000.
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x31675350)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(1, "epilog")
            a.mov_reg_reg(R12, RAX)  # P1

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x3000)
            a.mov_reg_imm64(R8, 0x64615050)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "epilog")
            a.mov_rva64_rax(0x3000)  # Pad

            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x32675350)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(3, "epilog")
            a.mov_reg_reg(R13, RAX)  # P2

            a.mov_reg_imm64(RAX, 0x1111222233334444)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax
            a.mov_reg_imm64(RAX, 0x5555666677778888)
            a.emit(b"\x49\x89\x45\x00")  # mov [r13], rax

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(4, "epilog")
            a.mov_reg_reg(R14, RAX)  # PA1

            a.mov_reg_reg(RCX, R13)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(5, "epilog")
            a.mov_reg_reg(R15, RAX)  # PA2

            # Verify PA2 == PA1 + 0x1000
            a.emit(b"\x49\x8D\x8E\x00\x10\x00\x00")  # lea rcx, [r14+0x1000]
            a.cmp_rax_reg(RCX)
            a.jz("pa_adj_ok")
            a.mov_reg_imm64(RAX, 0xC0000E21)
            a.jmp_label("epilog")
            a.label("pa_adj_ok")

            # Map 2 pages (0x2000 B) via MmMapIoSpace(PA1, 0x2000, MmNonCached=0)
            a.mov_reg_reg(RCX, R14)
            a.mov_reg_imm64(RDX, 0x2000)
            a.xor_reg_reg(R8)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(6, "epilog")
            a.mov_reg_reg(RBX, RAX)  # MmioVa

            # Verify reads across page 0 and page 1 AND write back live to both P1 and P2!
            a.emit(b"\x48\x8B\x03")  # mov rax, [rbx]
            a.mov_reg_imm64(RCX, 0x1111222233334444)
            a.cmp_rax_reg(RCX)
            a.jz("mmio_p0_rd_ok")
            a.mov_reg_imm64(RAX, 0xC0000E22)
            a.jmp_label("epilog")
            a.label("mmio_p0_rd_ok")

            a.emit(b"\x48\x8B\x83\x00\x10\x00\x00")  # mov rax, [rbx+0x1000]
            a.mov_reg_imm64(RCX, 0x5555666677778888)
            a.cmp_rax_reg(RCX)
            a.jz("mmio_p1_rd_ok")
            a.mov_reg_imm64(RAX, 0xC0000E23)
            a.jmp_label("epilog")
            a.label("mmio_p1_rd_ok")

            a.mov_reg_imm64(RAX, 0xAAAA0000BBBB1111)
            a.emit(b"\x48\x89\x03")  # mov [rbx], rax
            a.mov_reg_imm64(RAX, 0xCCCC2222DDDD3333)
            a.emit(b"\x48\x89\x83\x00\x10\x00\x00")  # mov [rbx+0x1000], rax

            a.emit(b"\x49\x8B\x04\x24")  # mov rax, [r12] (P1 must see live write!)
            a.mov_reg_imm64(RCX, 0xAAAA0000BBBB1111)
            a.cmp_rax_reg(RCX)
            a.jz("mmio_p0_live_ok")
            a.mov_reg_imm64(RAX, 0xC0000E24)
            a.jmp_label("epilog")
            a.label("mmio_p0_live_ok")

            a.emit(b"\x49\x8B\x45\x00")  # mov rax, [r13] (P2 must see live write!)
            a.mov_reg_imm64(RCX, 0xCCCC2222DDDD3333)
            a.cmp_rax_reg(RCX)
            a.jz("mmio_p1_live_ok")
            a.mov_reg_imm64(RAX, 0xC0000E25)
            a.jmp_label("epilog")
            a.label("mmio_p1_live_ok")

            a.mov_reg_reg(RCX, RBX)
            a.mov_reg_imm64(RDX, 0x2000)
            a.call_iat(iat["MmUnmapIoSpace"])

            # 2) Build a manual 2-page scatter/gather MDL at .data+0x3100 with StartVa == NULL
            # and SWAPPED physical PFNs: PFN[0] = PA2 >> 12, PFN[1] = PA1 >> 12!
            # MDL layout (0x30 B): +0x00 Next=0, +0x08 Size=0x40, +0x0A MdlFlags=0x0002 (MDL_PAGES_LOCKED),
            # +0x10 Process=0, +0x18 MappedSystemVa=0, +0x20 StartVa=0, +0x28 ByteCount=0x2000, +0x2C ByteOffset=0.
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3100)
            a.mov_reg_imm64(RAX, 0x00020040)  # Size=0x40, MdlFlags=MDL_PAGES_LOCKED
            a.mov_rva64_rax(0x3108)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3110)
            a.mov_rva64_rax(0x3118)
            a.mov_rva64_rax(0x3120)  # StartVa = NULL
            a.mov_reg_imm64(RAX, 0x00002000)  # ByteCount = 0x2000, ByteOffset = 0
            a.mov_rva64_rax(0x3128)

            a.mov_reg_reg(RAX, R15)
            a.emit(b"\x48\xC1\xE8\x0C")  # shr rax, 12 -> PA2 >> 12
            a.mov_rva64_rax(0x3130)      # PFN[0] = P2
            a.mov_reg_reg(RAX, R14)
            a.emit(b"\x48\xC1\xE8\x0C")  # shr rax, 12 -> PA1 >> 12
            a.mov_rva64_rax(0x3138)      # PFN[1] = P1

            # MmMapLockedPagesSpecifyCache(Mdl, KernelMode=0, MmCached=1, NULL, 0, NormalPagePriority=16)
            a.lea_reg_rva(RCX, 0x3100)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 1)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.mov_reg_imm64(RAX, 16)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["MmMapLockedPagesSpecifyCache"])
            a.fail_if_zero(7, "epilog")
            a.mov_reg_reg(RBX, RAX)

            # [RBX + 0] must read P2 (0xCCCC2222DDDD3333) and [RBX + 0x1000] must read P1 (0xAAAA0000BBBB1111)!
            a.emit(b"\x48\x8B\x03")
            a.mov_reg_imm64(RCX, 0xCCCC2222DDDD3333)
            a.cmp_rax_reg(RCX)
            a.jz("sg_mdl_p0_ok")
            a.mov_reg_imm64(RAX, 0xC0000E26)
            a.jmp_label("epilog")
            a.label("sg_mdl_p0_ok")

            a.emit(b"\x48\x8B\x83\x00\x10\x00\x00")
            a.mov_reg_imm64(RCX, 0xAAAA0000BBBB1111)
            a.cmp_rax_reg(RCX)
            a.jz("sg_mdl_p1_ok")
            a.mov_reg_imm64(RAX, 0xC0000E27)
            a.jmp_label("epilog")
            a.label("sg_mdl_p1_ok")

            # Mutate [RBX + 0x1000] -> must update P1 ([R12]) live!
            a.mov_reg_imm64(RAX, 0x777788889999AAAA)
            a.emit(b"\x48\x89\x83\x00\x10\x00\x00")
            a.emit(b"\x49\x8B\x04\x24")
            a.mov_reg_imm64(RCX, 0x777788889999AAAA)
            a.cmp_rax_reg(RCX)
            a.jz("sg_mdl_live_ok")
            a.mov_reg_imm64(RAX, 0xC0000E28)
            a.jmp_label("epilog")
            a.label("sg_mdl_live_ok")

            a.mov_reg_reg(RCX, RBX)
            a.lea_reg_rva(RDX, 0x3100)
            a.call_iat(iat["MmUnmapLockedPages"])

            # 3) < 16 MB ISA/DMA contiguous bounds: Lowest=0, Highest=0x00FFFFFF, Boundary=0x10000 (64 KB), Size=0x2000
            a.mov_reg_imm64(RCX, 0x2000)
            a.xor_reg_reg(RDX)
            a.mov_reg_imm64(R8, 0x00FFFFFF)
            a.mov_reg_imm64(R9, 0x10000)
            a.mov_reg_imm64(RAX, 1)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.fail_if_zero(8, "epilog")
            a.mov_reg_reg(RBX, RAX)

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(9, "epilog")
            # Last byte PA + 0x1FFF must be <= 0x00FFFFFF AND must not cross a 64 KB boundary!
            a.emit(b"\x48\x8D\x88\xFF\x1F\x00\x00")  # lea rcx, [rax+0x1FFF]
            a.mov_reg_imm64(RDX, 0x00FFFFFF)
            a.emit(b"\x48\x39\xD1")  # cmp rcx, rdx
            a.jbe_label = "dma_hi_ok"
            a.jcc_label(0x86, "dma_hi_ok")  # jbe
            a.mov_reg_imm64(RAX, 0xC0000E29)
            a.jmp_label("epilog")
            a.label("dma_hi_ok")

            a.emit(b"\x48\xC1\xE8\x10")  # shr rax, 16
            a.emit(b"\x48\xC1\xE9\x10")  # shr rcx, 16
            a.cmp_rax_reg(RCX)
            a.jz("dma_boundary_ok")
            a.mov_reg_imm64(RAX, 0xC0000E2A)
            a.jmp_label("epilog")
            a.label("dma_boundary_ok")

            a.mov_reg_reg(RCX, RBX)
            a.call_iat(iat["MmFreeContiguousMemory"])

            # 4) Impossible bounds (Lowest > Highest) must return NULL!
            a.mov_reg_imm64(RCX, 0x1000)
            a.mov_reg_imm64(RDX, 0x00200000)
            a.mov_reg_imm64(R8, 0x00100000)
            a.xor_reg_reg(R9)
            a.mov_rsp_off_reg(0x20, R9)
            a.call_iat(iat["MmAllocateContiguousMemorySpecifyCache"])
            a.test_rax_rax()
            a.jz("dma_impossible_ok")
            a.mov_reg_imm64(RAX, 0xC0000E2B)
            a.jmp_label("epilog")
            a.label("dma_impossible_ok")

            a.xor_reg_reg(RAX)
            a.label("epilog")
            a.add_rsp(0x50)
            a.pop_reg(R15)
            a.pop_reg(R14)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code)
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))

    def test_snapshot_preserves_mmio_alias_and_physical_mappings(self) -> None:
        imports = [
            "IoCreateDevice",
            "ExAllocatePoolWithTag",
            "MmGetPhysicalAddress",
            "MmMapIoSpace",
            "MmCopyMemory",
            "IofCompleteRequest",
        ]

        data_init = bytearray(0x100)
        dev_len, _ = _put_wstr(data_init, 0x40, "\\Device\\SnapPhysDev")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.sub_rsp(0x48)
            a.mov_reg_reg(RBX, RCX)

            # MajorFunction[IRP_MJ_DEVICE_CONTROL=14] (+0xE0) -> ioctl_handler
            a.lea_reg_label(RAX, "ioctl_handler")
            a.emit(b"\x48\x89\x83" + struct.pack("<i", 0xE0))

            a.mov_reg_imm64(RAX, (dev_len & 0xFFFF) | (((dev_len + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3000)
            a.lea_reg_rva(RAX, 0x3040)
            a.mov_rva64_rax(0x3008)

            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.lea_reg_rva(R8, 0x3000)
            a.mov_reg_imm64(R9, 0x22)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x20, RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.lea_reg_rva(RAX, 0x3010)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["IoCreateDevice"])
            a.fail_if_nonzero_eax(1, "entry_done")

            # Allocate pool page P, store sentinel, register PA, and map MmioVa in MdlAliasMap!
            a.xor_reg_reg(RCX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.mov_reg_imm64(R8, 0x5048534E)
            a.call_iat(iat["ExAllocatePoolWithTag"])
            a.fail_if_zero(2, "entry_done")
            a.mov_reg_reg(R12, RAX)
            a.mov_rva64_rax(0x3018)  # SavedPoolVa
            a.mov_reg_imm64(RAX, 0x51A95A7711223344)
            a.emit(b"\x49\x89\x04\x24")  # mov [r12], rax

            a.mov_reg_reg(RCX, R12)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.fail_if_zero(3, "entry_done")
            a.mov_rva64_rax(0x3020)  # SavedPhysAddr

            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x1000)
            a.xor_reg_reg(R8)
            a.call_iat(iat["MmMapIoSpace"])
            a.fail_if_zero(4, "entry_done")
            a.mov_rva64_rax(0x3028)  # SavedMmioAliasVa
            a.xor_reg_reg(RAX)

            a.label("entry_done")
            a.add_rsp(0x48)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # IoctlHandler(DeviceObject=RCX, Irp=RDX) after LoadSnapshot!
            a.label("ioctl_handler")
            a.push_reg(RBX)
            a.sub_rsp(0x40)
            a.mov_reg_reg(RBX, RDX)

            # 1) SavedMmioAliasVa (0xFFFFB800...) must be mapped & readable in loaded snapshot!
            a.mov_rax_rva64(0x3028)
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax]
            a.mov_reg_imm64(RCX, 0x51A95A7711223344)
            a.cmp_rax_reg(RCX)
            a.jz("alias_restored_ok")
            a.mov_reg_imm64(RAX, 0xC0000E31)
            a.jmp_label("ioctl_finish")
            a.label("alias_restored_ok")

            # 2) MmGetPhysicalAddress(SavedPoolVa) must match pre-snapshot SavedPhysAddr!
            a.mov_rax_rva64(0x3018)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["MmGetPhysicalAddress"])
            a.emit(b"\x48\x8B\x0D" + struct.pack("<i", 0x3020 - (a.rva + 7)))
            a.cmp_rax_reg(RCX)
            a.jz("pa_identity_ok")
            a.mov_reg_imm64(RAX, 0xC0000E32)
            a.jmp_label("ioctl_finish")
            a.label("pa_identity_ok")

            # 3) MmCopyMemory(Dst, SavedPhysAddr, 8, MM_COPY_MEMORY_PHYSICAL=1, &Transferred) must read sentinel!
            a.lea_reg_rva(RCX, 0x3030)
            a.mov_rax_rva64(0x3020)
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(R8, 8)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x3038)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["MmCopyMemory"])
            a.emit(b"\x85\xC0")
            a.jz("phys_copy_st_ok")
            a.mov_reg_imm64(RAX, 0xC0000E33)
            a.jmp_label("ioctl_finish")
            a.label("phys_copy_st_ok")

            a.mov_rax_rva64(0x3030)
            a.mov_reg_imm64(RCX, 0x51A95A7711223344)
            a.cmp_rax_reg(RCX)
            a.jz("phys_copy_val_ok")
            a.mov_reg_imm64(RAX, 0xC0000E34)
            a.jmp_label("ioctl_finish")
            a.label("phys_copy_val_ok")
            a.xor_reg_reg(RAX)

            a.label("ioctl_finish")
            a.emit(b"\x89\x43\x30")  # Irp->IoStatus.Status = eax
            a.emit(b"\x48\xC7\x43\x38\x00\x00\x00\x00")
            a.push_reg(RAX)
            a.sub_rsp(0x28)
            a.mov_reg_reg(RCX, RBX)
            a.xor_reg_reg(RDX)
            a.call_iat(iat["IofCompleteRequest"])
            a.add_rsp(0x28)
            a.pop_reg(RAX)
            a.add_rsp(0x40)
            a.pop_reg(RBX)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            snap_dir = work / "snap_phys"
            replay_json = work / "ioctl.json"
            replay_json.write_text(
                json.dumps({"ops": [{"op": "ioctl", "code": "0x00222000", "in_hex": "", "out_len": 16}]}),
                encoding="utf-8",
            )
            _, sum_save = self.run_kevlar(work, sys_bytes, extra_args=["--save-snapshot", str(snap_dir)])
            self.assertEqual(int(sum_save["driver_entry_status"], 16), 0, json.dumps(sum_save, indent=2))
            self.assertTrue((snap_dir / "phys_map.tsv").is_file(), "phys_map.tsv must be persisted in snapshot")

            work_load = work / "load_run"
            work_load.mkdir()
            _, sum_load = self.run_kevlar(
                work_load,
                sys_bytes,
                extra_args=["--load-snapshot", str(snap_dir), "--replay-ioctl", str(replay_json)],
            )
            replays = sum_load.get("ioctl_replay_results", [])
            self.assertEqual(len(replays), 1, json.dumps(sum_load, indent=2))
            self.assertEqual(int(replays[0]["status"], 16), 0, json.dumps(sum_load, indent=2))

    def test_ob_callbacks_live_access_strip_and_hermetic_thread_info(self) -> None:
        imports = [
            "ObRegisterCallbacks",
            "ObUnRegisterCallbacks",
            "ObReferenceObjectByHandle",
            "ObfDereferenceObject",
            "PsProcessType",
            "PsThreadType",
            "ZwOpenProcess",
            "ZwOpenThread",
            "ZwDuplicateObject",
            "ZwQueryInformationThread",
            "ZwSetInformationThread",
            "ZwWaitForSingleObject",
            "ZwClose",
            "PsCreateSystemThread",
            "PsTerminateSystemThread",
        ]

        data_init = bytearray(0x700)
        alt_len, _ = _put_wstr(data_init, 0x100, "320910")

        def build_code(a: Asm64, iat: dict[str, int]) -> int:
            a.push_reg(RBX)
            a.push_reg(R12)
            a.push_reg(R13)
            a.sub_rsp(0x60)

            # Build 2 OB_OPERATION_REGISTRATIONs at .data+0x3200 (0x40 B total):
            # [0]: PsProcessType (POBJECT_TYPE*), Operations=3 (CREATE|DUPLICATE), Pre=ob_pre_cb, Post=ob_post_cb
            # [1]: PsThreadType  (POBJECT_TYPE*), Operations=3 (CREATE|DUPLICATE), Pre=ob_pre_cb, Post=ob_post_cb
            a.mov_rax_rva64(iat["PsProcessType"])
            a.mov_rva64_rax(0x3200)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rva64_rax(0x3208)
            a.lea_reg_label(RAX, "ob_pre_cb")
            a.mov_rva64_rax(0x3210)
            a.lea_reg_label(RAX, "ob_post_cb")
            a.mov_rva64_rax(0x3218)

            a.mov_rax_rva64(iat["PsThreadType"])
            a.mov_rva64_rax(0x3220)
            a.mov_reg_imm64(RAX, 3)
            a.mov_rva64_rax(0x3228)
            a.lea_reg_label(RAX, "ob_pre_cb")
            a.mov_rva64_rax(0x3230)
            a.lea_reg_label(RAX, "ob_post_cb")
            a.mov_rva64_rax(0x3238)

            # OB_CALLBACK_REGISTRATION at .data+0x3250:
            # +0x00 Version=0x0100, OperationRegistrationCount=2 -> 0x00020100
            # +0x08 Altitude UNICODE_STRING (16 B)
            # +0x18 RegistrationContext = 0xABCD0001
            # +0x20 OperationRegistration = 0x3200
            a.mov_reg_imm64(RAX, 0x00020100)
            a.mov_rva64_rax(0x3250)
            a.mov_reg_imm64(RAX, (alt_len & 0xFFFF) | (((alt_len + 2) & 0xFFFF) << 16))
            a.mov_rva64_rax(0x3258)
            a.lea_reg_rva(RAX, 0x3100)
            a.mov_rva64_rax(0x3260)
            a.mov_reg_imm64(RAX, 0xABCD0001)
            a.mov_rva64_rax(0x3268)
            a.lea_reg_rva(RAX, 0x3200)
            a.mov_rva64_rax(0x3270)

            a.lea_reg_rva(RCX, 0x3250)
            a.lea_reg_rva(RDX, 0x3280)  # &ObRegHandle
            a.call_iat(iat["ObRegisterCallbacks"])
            a.fail_if_nonzero_eax(1, "epilog")

            # Empty OBJECT_ATTRIBUTES at .data+0x3300 (Length=48) and CLIENT_ID(PID=4, TID=0) at .data+0x3340
            a.mov_reg_imm64(RAX, 48)
            a.mov_rva64_rax(0x3300)
            a.mov_reg_imm64(RAX, 4)
            a.mov_rva64_rax(0x3340)
            a.xor_reg_reg(RAX)
            a.mov_rva64_rax(0x3348)

            # 1) ZwOpenProcess(&ProcH, 0x001FFFFF, &Oa, &Cid) -> PreOperation must strip 0x0020 -> 0x001FFFDF!
            a.lea_reg_rva(RCX, 0x3350)
            a.mov_reg_imm64(RDX, 0x001FFFFF)
            a.lea_reg_rva(R8, 0x3300)
            a.lea_reg_rva(R9, 0x3340)
            a.call_iat(iat["ZwOpenProcess"])
            a.fail_if_nonzero_eax(2, "epilog")

            # ObReferenceObjectByHandle(ProcH, 0, *PsProcessType, 0, &Obj, &HandleInfo at 0x3380)
            a.mov_rax_rva64(0x3350)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.mov_rax_rva64(iat["PsProcessType"])
            a.emit(b"\x48\x8B\x00")  # mov rax, [rax] (*PsProcessType)
            a.mov_reg_reg(R8, RAX)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3370)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3380)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(3, "epilog")

            # HandleInfo.GrantedAccess at [0x3384] must equal 0x001FFFDF!
            a.mov_rax_rva64(0x3380)
            a.emit(b"\x48\xC1\xE8\x20")  # shr rax, 32 -> GrantedAccess
            a.cmp_eax_imm32(0x001FFFDF)
            a.jz("proc_granted_ok")
            a.mov_reg_imm64(RAX, 0xC0000E41)
            a.jmp_label("epilog")
            a.label("proc_granted_ok")

            # 2) ZwDuplicateObject(-1, ProcH, -1, &DupH, 0x001FFFFF, 0, 0) -> OB_OPERATION_HANDLE_DUPLICATE strips 0x20!
            a.mov_reg_imm64(RCX, 0xFFFFFFFFFFFFFFFF)
            a.mov_rax_rva64(0x3350)
            a.mov_reg_reg(RDX, RAX)
            a.mov_reg_imm64(R8, 0xFFFFFFFFFFFFFFFF)
            a.lea_reg_rva(R9, 0x3358)
            a.mov_reg_imm64(RAX, 0x001FFFFF)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["ZwDuplicateObject"])
            a.fail_if_nonzero_eax(4, "epilog")

            a.mov_rax_rva64(0x3358)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.mov_rax_rva64(iat["PsProcessType"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R8, RAX)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3370)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x3388)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(5, "epilog")

            a.mov_rax_rva64(0x3388)
            a.emit(b"\x48\xC1\xE8\x20")
            a.cmp_eax_imm32(0x001FFFDF)
            a.jz("dup_granted_ok")
            a.mov_reg_imm64(RAX, 0xC0000E42)
            a.jmp_label("epilog")
            a.label("dup_granted_ok")

            # 3) Spawn worker thread via PsCreateSystemThread(&WorkerH, 0x1FFFFF, NULL, NULL, &WorkerCid, worker_fn, 0)
            a.lea_reg_rva(RCX, 0x3360)
            a.mov_reg_imm64(RDX, 0x001FFFFF)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3390)  # WorkerCid (UniqueProcess, UniqueThread)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_label(RAX, "worker_fn")
            a.mov_reg_reg(R12, RAX)     # Save expected StartRoutine VA in R12
            a.mov_rsp_off_reg(0x28, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x30, RAX)
            a.call_iat(iat["PsCreateSystemThread"])
            a.fail_if_nonzero_eax(6, "epilog")

            # Open worker thread via ZwOpenThread(&OpenThrH, 0x001FFFFF, &Oa, &WorkerCid)
            a.lea_reg_rva(RCX, 0x3368)
            a.mov_reg_imm64(RDX, 0x001FFFFF)
            a.lea_reg_rva(R8, 0x3300)
            a.lea_reg_rva(R9, 0x3390)
            a.call_iat(iat["ZwOpenThread"])
            a.fail_if_nonzero_eax(7, "epilog")

            # Referencing thread handle as *PsProcessType MUST fail with STATUS_OBJECT_TYPE_MISMATCH (0xC0000024)!
            a.mov_rax_rva64(0x3368)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.mov_rax_rva64(iat["PsProcessType"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R8, RAX)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3370)
            a.mov_rsp_off_reg(0x20, RAX)
            a.xor_reg_reg(RAX)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.cmp_eax_imm32(0xC0000024)
            a.jz("type_mismatch_ok")
            a.mov_reg_imm64(RAX, 0xC0000E43)
            a.jmp_label("epilog")
            a.label("type_mismatch_ok")

            # Referencing thread handle as *PsThreadType succeeds and reports stripped GrantedAccess == 0x001FFFDF!
            a.mov_rax_rva64(0x3368)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.mov_rax_rva64(iat["PsThreadType"])
            a.emit(b"\x48\x8B\x00")
            a.mov_reg_reg(R8, RAX)
            a.xor_reg_reg(R9)
            a.lea_reg_rva(RAX, 0x3370)
            a.mov_rsp_off_reg(0x20, RAX)
            a.lea_reg_rva(RAX, 0x33A0)
            a.mov_rsp_off_reg(0x28, RAX)
            a.call_iat(iat["ObReferenceObjectByHandle"])
            a.fail_if_nonzero_eax(8, "epilog")

            a.mov_rax_rva64(0x33A0)
            a.emit(b"\x48\xC1\xE8\x20")
            a.cmp_eax_imm32(0x001FFFDF)
            a.jz("thr_granted_ok")
            a.mov_reg_imm64(RAX, 0xC0000E44)
            a.jmp_label("epilog")
            a.label("thr_granted_ok")

            # Verify PostOperation ran on all 3 handle ops (ZwOpenProcess, ZwDuplicateObject, ZwOpenThread) with CallContext!
            a.mov_rax_rva64(0x33F0)  # PostCallbackValidCount
            a.cmp_eax_imm32(3)
            a.jae("post_count_ok")
            a.mov_reg_imm64(RAX, 0xC0000E45)
            a.jmp_label("epilog")
            a.label("post_count_ok")

            # 4) Hermetic ZwQueryInformationThread(OpenThrH, ThreadQuerySetWin32StartAddress=9, &StartVa, 8, &RetLen)
            a.mov_rax_rva64(0x3368)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 9)
            a.lea_reg_rva(R8, 0x33B0)
            a.mov_reg_imm64(R9, 8)
            a.lea_reg_rva(RAX, 0x33B8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationThread"])
            a.fail_if_nonzero_eax(9, "epilog")

            a.mov_rax_rva64(0x33B0)
            a.cmp_rax_reg(R12)  # must match worker_fn VA!
            a.jz("start_addr_ok")
            a.mov_reg_imm64(RAX, 0xC0000E46)
            a.jmp_label("epilog")
            a.label("start_addr_ok")

            # ThreadHideFromDebugger (0x11): initially 0, after ZwSetInformationThread(OpenThrH, 0x11, NULL, 0) -> 1!
            a.mov_reg_imm64(RAX, 0xFF)
            a.mov_rva64_rax(0x33C0)
            a.mov_rax_rva64(0x3368)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x11)
            a.lea_reg_rva(R8, 0x33C0)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x33B8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationThread"])
            a.fail_if_nonzero_eax(10, "epilog")

            a.mov_rax_rva64(0x33C0)
            a.emit(b"\x84\xC0")  # test al, al -> must be 0
            a.jz("hide_init_zero_ok")
            a.mov_reg_imm64(RAX, 0xC0000E47)
            a.jmp_label("epilog")
            a.label("hide_init_zero_ok")

            a.mov_rax_rva64(0x3368)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x11)
            a.xor_reg_reg(R8)
            a.xor_reg_reg(R9)
            a.call_iat(iat["ZwSetInformationThread"])
            a.fail_if_nonzero_eax(11, "epilog")

            a.mov_rax_rva64(0x3368)
            a.mov_reg_reg(RCX, RAX)
            a.mov_reg_imm64(RDX, 0x11)
            a.lea_reg_rva(R8, 0x33C0)
            a.mov_reg_imm64(R9, 1)
            a.lea_reg_rva(RAX, 0x33B8)
            a.mov_rsp_off_reg(0x20, RAX)
            a.call_iat(iat["ZwQueryInformationThread"])
            a.fail_if_nonzero_eax(12, "epilog")

            a.mov_rax_rva64(0x33C0)
            a.emit(b"\x3C\x01")  # cmp al, 1
            a.jz("hide_set_one_ok")
            a.mov_reg_imm64(RAX, 0xC0000E48)
            a.jmp_label("epilog")
            a.label("hide_set_one_ok")

            # Wait for worker thread and clean up Ob callbacks & handles
            a.mov_rax_rva64(0x3360)
            a.mov_reg_reg(RCX, RAX)
            a.xor_reg_reg(RDX)
            a.xor_reg_reg(R8)
            a.call_iat(iat["ZwWaitForSingleObject"])

            a.mov_rax_rva64(0x3280)
            a.mov_reg_reg(RCX, RAX)
            a.call_iat(iat["ObUnRegisterCallbacks"])
            a.xor_reg_reg(RAX)

            a.label("epilog")
            a.add_rsp(0x60)
            a.pop_reg(R13)
            a.pop_reg(R12)
            a.pop_reg(RBX)
            a.ret()

            # OB_PRE_OPERATION_CALLBACK(RegistrationContext=RCX, OperationInformation=RDX)
            a.label("ob_pre_cb")
            a.mov_reg_imm64(RAX, 0xABCD0001)
            a.cmp_rax_reg(RCX)
            a.jnz("ob_pre_done")
            a.mov_reg_imm64(RAX, 0xCA11C0DE55AA1122)
            a.emit(b"\x48\x89\x42\x18")  # PreInfo->CallContext = sentinel
            a.emit(b"\x48\x8B\x42\x20")  # rax = PreInfo->Parameters
            a.emit(b"\x81\x20\xDF\xFF\xFF\xFF")  # and dword ptr [rax], ~0x20
            a.label("ob_pre_done")
            a.xor_reg_reg(RAX)
            a.ret()

            # OB_POST_OPERATION_CALLBACK(RegistrationContext=RCX, OperationInformation=RDX)
            a.label("ob_post_cb")
            a.mov_reg_imm64(RAX, 0xABCD0001)
            a.cmp_rax_reg(RCX)
            a.jnz("ob_post_done")
            a.emit(b"\x48\x8B\x42\x18")  # rax = PostInfo->CallContext
            a.mov_reg_imm64(RCX, 0xCA11C0DE55AA1122)
            a.cmp_rax_reg(RCX)
            a.jnz("ob_post_done")
            a.mov_rax_rva64(0x33F0)
            a.emit(b"\x48\xFF\xC0")  # inc rax
            a.mov_rva64_rax(0x33F0)
            a.label("ob_post_done")
            a.ret()

            # Worker thread routine
            a.label("worker_fn")
            a.sub_rsp(0x28)
            a.xor_reg_reg(RCX)
            a.call_iat(iat["PsTerminateSystemThread"])
            a.add_rsp(0x28)
            a.ret()
            return 0x1000

        sys_bytes = build_synthetic_sys(imports, build_code, data_blob=bytes(data_init))
        with tempfile.TemporaryDirectory() as tmp:
            _, summary = self.run_kevlar(Path(tmp), sys_bytes)
            self.assertEqual(int(summary["driver_entry_status"], 16), 0, json.dumps(summary, indent=2))


if __name__ == "__main__":
    unittest.main()
